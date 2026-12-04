# emacs: -*- mode: python; py-indent-offset: 4; indent-tabs-mode: t -*-
# vi: set ft=python sts=4 ts=4 sw=4 noet :

# This file is part of Fail2Ban.
#
# Fail2Ban is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# Fail2Ban is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with Fail2Ban; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

"""Tests for rotation handoff: supplement-read of unprocessed log tail.

Covers the properties required for the rotation catch-up feature:
- records written to the old file tail just before rotation are caught up;
- handoff keeps chronological order (old tail before the new file);
- rename/date-suffix and copytruncate styles are recognized;
- restart/position recovery keeps using the existing recognition rules;
- several paths aliasing the same historical content never amplify counts;
- resources of detached/rotated readers are released;
- the polling backend (real thread) gets the same ordered records.
"""

import os
import shutil
import tempfile
import time
import unittest

from ..server.filter import FileContainer, _LineDedup
from ..server.filterpoll import FilterPoll
from ..server.utils import Utils
from .dummyjail import DummyJail

try:
	from ..server.filterpyinotify import FilterPyinotify
	_HAS_PYINOTIFY = True
except ImportError:  # pragma: no cover - depends on optional dependency
	FilterPyinotify = None
	_HAS_PYINOTIFY = False

FAIL_REGEX = (r"(?:Authentication failure|Failed [-/\w+]+) for"
              r"(?: [iI](?:llegal|nvalid) user)? .* from <HOST>")
DATE_PATTERN = r'^%Y-%m-%d %H:%M:%S'


def _line(ip, kind="fail", when=None):
	when = when or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
	if kind == "fail":
		msg = "Authentication failure for root"
	else:
		msg = "Accepted publickey for root"
	return ("%s [sshd] %s from %s port 1234 ssh2\n" % (when, msg, ip)).encode()


class RotationHandoffBase(unittest.TestCase):

	def setUp(self):
		super(RotationHandoffBase, self).setUp()
		self.tmp = tempfile.mkdtemp(prefix="f2b-rot-handoff-")
		self.path = os.path.join(self.tmp, "auth.log")

	def tearDown(self):
		shutil.rmtree(self.tmp, ignore_errors=True)
		super(RotationHandoffBase, self).tearDown()

	def makeFilter(self, cls=FilterPoll, maxRetry=100, db=None):
		jail = DummyJail(name="RotHandoffJail")
		if db is not None:
			jail.database = db
		flt = cls(jail)
		flt.setMaxRetry(maxRetry)
		flt.setDatePattern(DATE_PATTERN)
		flt.addFailRegex(FAIL_REGEX)
		flt.active = True
		flt.sleeptime = 0.05
		return flt, jail

	def writeLines(self, path, lines, mode="ab"):
		with open(path, mode) as f:
			for l in lines:
				f.write(l)
			f.flush()

	def rotateRenameCreate(self, suffix=".1", newLines=()):
		"""Classic rotation: rename monitored path aside, create a new one."""
		oldPath = self.path + suffix
		os.rename(self.path, oldPath)
		self.writeLines(self.path, list(newLines), mode="wb")
		return oldPath

	def drainTickets(self, jail):
		tickets = []
		while True:
			t = jail.getFailTicket()
			if not t:
				break
			tickets.append((str(t.getID()), t.getAttempt()))
		return tickets


class LineDedupTests(unittest.TestCase):

	def testOwnerSemanticsAndRelease(self):
		d = _LineDedup()
		fid = (1, 2)
		# first reader owns the line
		self.assertFalse(d.check(fid, 10, token="A"))
		# another reader reaching the same physical line is duplicate
		self.assertTrue(d.check(fid, 10, token="B"))
		# same reader re-checking its own key is not duplicate
		self.assertFalse(d.check(fid, 10, token="A"))
		# different offset is a different line
		self.assertFalse(d.check(fid, 20, token="B"))
		# releasing A removes only A-owned keys (offset 10)
		d.release("A")
		self.assertFalse(d.check(fid, 10, token="C"))
		# identity invalidation (in-place rewrite) drops all keys
		d.check(fid, 20, token="B")
		d.forget(fid)
		self.assertFalse(d.check(fid, 20, token="C"))

	def testNoneIdentityNeverDedups(self):
		d = _LineDedup()
		self.assertFalse(d.check(None, 0, "A"))
		self.assertFalse(d.check(None, 0, "B"))


class RotationHandoffDirectTests(RotationHandoffBase):
	"""Direct getFailures() calls (deterministic, no background thread)."""

	def testRenameRotationCatchesTailAndBansOnce(self):
		# One initial failure (below maxretry=3), then the race: two more
		# failure records appended to the old tail before rotation.
		self.writeLines(self.path, [_line("10.0.0.1")], mode="wb")
		flt, jail = self.makeFilter(maxRetry=3)
		flt.addLogPath(self.path, autoSeek=False)
		flt.getFailures(self.path)
		self.assertEqual(flt.failManager.getFailTotal(), 1)
		self.assertEqual(self.drainTickets(jail), [])

		self.writeLines(self.path, [_line("10.0.0.1"), _line("10.0.0.1")])
		self.rotateRenameCreate(newLines=[_line("10.0.0.9", "ok")])

		flt.getFailures(self.path)
		# all three unique failure attempts counted exactly once:
		self.assertEqual(flt.failManager.getFailTotal(), 3)
		# the tail pushed the IP to maxretry -> exactly one ban ticket:
		self.assertEqual(self.drainTickets(jail), [("10.0.0.1", 3)])
		# handoff reader and main container handles are closed:
		self.assertIsNone(flt.getLog(self.path)._FileContainer__handler)

	def testHandoffOrderIsOldTailBeforeNewFile(self):
		self.writeLines(self.path, [_line("10.0.0.1")], mode="wb")
		flt, jail = self.makeFilter()
		flt.addLogPath(self.path, autoSeek=False)
		flt.getFailures(self.path)

		order = []
		orig = flt.processLineAndAdd

		def spy(line, date=None):
			order.append(line.split(" from ")[-1].split()[0])
			return orig(line, date)

		flt.processLineAndAdd = spy
		self.writeLines(self.path, [_line("10.0.0.2"), _line("10.0.0.3")])
		self.rotateRenameCreate(newLines=[_line("10.0.0.9", "ok"), _line("10.0.0.4")])
		flt.getFailures(self.path)
		# old tail lines (including the non-failure new-file line position)
		# are delivered before the new file's lines, in file order:
		self.assertEqual(order, ["10.0.0.2", "10.0.0.3", "10.0.0.9", "10.0.0.4"])
		self.assertEqual(flt.failManager.getFailTotal(), 4)

	def testDateSuffixedRotationName(self):
		self.writeLines(self.path, [_line("11.0.0.1")], mode="wb")
		flt, jail = self.makeFilter()
		flt.addLogPath(self.path, autoSeek=False)
		flt.getFailures(self.path)
		self.writeLines(self.path, [_line("11.0.0.2"), _line("11.0.0.2")])
		# rotation with a date-style suffix (no numeric .1):
		os.rename(self.path, os.path.join(self.tmp, "auth.log-20261204"))
		self.writeLines(self.path, [_line("11.0.0.3")], mode="wb")
		flt.getFailures(self.path)
		self.assertEqual(flt.failManager.getFailTotal(), 4)

	def testCopytruncateStyleRotation(self):
		# first line is the hash anchor of the original file
		self.writeLines(self.path, [_line("12.0.0.1"), _line("12.0.0.1", "ok")], mode="wb")
		flt, jail = self.makeFilter()
		flt.addLogPath(self.path, autoSeek=False)
		flt.getFailures(self.path)
		self.assertEqual(flt.failManager.getFailTotal(), 1)

		self.writeLines(self.path, [_line("12.0.0.2"), _line("12.0.0.2")])
		copyPath = self.path + ".1"
		shutil.copyfile(self.path, copyPath)   # copytruncate preserves content
		self.writeLines(self.path, [_line("12.0.0.9", "ok")], mode="wb")  # truncate

		flt.getFailures(self.path)
		# initial failure + two tail failures recovered from the copy,
		# each once (the rewritten current file has no matching line):
		self.assertEqual(flt.failManager.getFailTotal(), 3)

	def testAliasedPathsSameContentDoNotAmplify(self):
		alias = os.path.join(self.tmp, "alias.log")
		self.writeLines(self.path, [
			_line("13.0.0.1"), _line("13.0.0.2"), _line("13.0.0.1")], mode="wb")
		os.link(self.path, alias)                # hardlink: same (dev, ino)
		flt, jail = self.makeFilter()
		flt.addLogPath(self.path, autoSeek=False)
		flt.addLogPath(alias, autoSeek=False)
		# poll both paths in registration order, as the backend would:
		flt.getFailures(self.path)
		flt.getFailures(alias)
		self.assertEqual(flt.failManager.getFailTotal(), 3)

		# append a tail record, then rotate the primary name away; the alias
		# still references the old inode and the handoff discovers it too:
		self.writeLines(self.path, [_line("13.0.0.3")])
		os.rename(self.path, self.path + ".rot")
		self.writeLines(self.path, [_line("13.0.0.4")], mode="wb")
		flt.getFailures(self.path)
		flt.getFailures(alias)
		# 3 original + 1 old tail + 1 new file = 5 unique lines, never doubled:
		self.assertEqual(flt.failManager.getFailTotal(), 5)
		flt.delLogPath(self.path)
		flt.delLogPath(alias)

	def testRemoveAndReaddPathKeepsReprocessingSemantics(self):
		# The established behavior (covered by MonitorFailures.test_delLogPath)
		# must survive the dedup: removing a path releases its keys and a
		# re-added container re-reads the history from its position 0.
		self.writeLines(self.path, [_line("14.0.0.1")], mode="wb")
		flt, jail = self.makeFilter(maxRetry=2)
		flt.addLogPath(self.path, autoSeek=False)
		flt.getFailures(self.path)
		self.assertEqual(flt.failManager.getFailTotal(), 1)
		self.assertEqual(self.drainTickets(jail), [])
		flt.delLogPath(self.path)

		flt.addLogPath(self.path, autoSeek=False)
		flt.getFailures(self.path)
		# the same line is processed again for the new monitoring relationship:
		self.assertEqual(flt.failManager.getFailTotal(), 2)
		# second attempt reaches maxretry -> one ban ticket (no dedup suppression):
		self.assertEqual(self.drainTickets(jail), [("14.0.0.1", 2)])
		flt.delLogPath(self.path)

	def testHandoffReadersAreClosedAfterDrain(self):
		self.writeLines(self.path, [_line("15.0.0.1")], mode="wb")
		flt, jail = self.makeFilter()
		flt.addLogPath(self.path, autoSeek=False)
		flt.getFailures(self.path)
		self.writeLines(self.path, [_line("15.0.0.2")])
		self.rotateRenameCreate()
		# spy on FileContainer.close to ensure every temporary reader closes:
		closed = []
		origFcClose = FileContainer.close

		def closeSpy(self):
			closed.append(self.getFileName())
			return origFcClose(self)

		FileContainer.close = closeSpy
		try:
			flt.getFailures(self.path)
		finally:
			FileContainer.close = origFcClose
		# the rotated old file reader was closed (plus the main container):
		self.assertIn(self.path + ".1", closed)
		self.assertIsNone(flt.getLog(self.path)._FileContainer__handler)
		flt.delLogPath(self.path)


class RotationHandoffPollThreadTests(RotationHandoffBase):
	"""End-to-end through a real filter thread + monitoring backend."""

	def _runRotationRace(self, backendCls):
		self.writeLines(self.path, [_line("16.0.0.1")], mode="wb")
		flt, jail = self.makeFilter(cls=backendCls, maxRetry=3)
		flt.addLogPath(self.path, autoSeek=False)
		flt.start()
		try:
			self.assertTrue(Utils.wait_for(flt.isAlive, 5))
			self.assertTrue(Utils.wait_for(
				lambda: flt.failManager.getFailTotal() >= 1, 10))

			# the race window: tail records written to the old file, then rotate
			self.writeLines(self.path, [_line("16.0.0.1"), _line("16.0.0.1")])
			self.rotateRenameCreate(newLines=[_line("16.0.0.9", "ok")])

			# all three attempts (1 initial + 2 tail) counted -> ban issued
			self.assertTrue(Utils.wait_for(
				lambda: flt.failManager.getFailTotal() >= 3, 10),
				"rotation tail was not caught by the %s backend" % backendCls.__name__)

			def gotTickets():
				tickets = self.drainTickets(jail)
				return tickets or None

			tickets = Utils.wait_for(gotTickets, 10)
			self.assertTrue(tickets, "expected a ban ticket after rotation handoff")
			self.assertIn(("16.0.0.1", 3), tickets)
			# exactly three failure records for the IP (no amplification):
			self.assertEqual(flt.failManager.getFailTotal(), 3)
		finally:
			flt.stop()
			flt.join()

	def testPollingThreadCatchesTailAndBans(self):
		self._runRotationRace(FilterPoll)

	@unittest.skipUnless(_HAS_PYINOTIFY, "pyinotify backend not available")
	def testPyinotifyThreadCatchesTailAndBans(self):
		self._runRotationRace(FilterPyinotify)


if __name__ == "__main__":
	unittest.main()
