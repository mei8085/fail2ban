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

# Fail2Ban developers

__author__ = "Fail2Ban Contributors"
__copyright__ = "Copyright (c) 2024 Fail2Ban Contributors"
__license__ = "GPL"

import calendar
import datetime
import os
import tempfile
import time
import unittest

from ..server import timezone as tzmod
from ..server.timezone import (
	getTimeZone, validateTimeZone, getLocalTimeZone,
	FixedOffsetTimeZone, IANATimeZone, LocalTimeZone,
)
from ..server.datedetector import DateDetector
from ..server.filter import FileFilter, FileContainer
from ..server.strptime import zone2offset
from .utils import LogCaptureTestCase, setUpMyTime, tearDownMyTime

try:
	from zoneinfo import ZoneInfo
except ImportError: # pragma: no cover
	try:
		from backports.zoneinfo import ZoneInfo
	except ImportError:
		ZoneInfo = None

HAS_IANA = ZoneInfo is not None or tzmod._HAS_PYTZ

#: a zone guaranteed to observe a DST switch (skipped if tz database missing):
IANA_ZONE = 'Europe/Berlin'

def _utc(ts):
	return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).replace(tzinfo=None)


class TimeZoneTest(LogCaptureTestCase):

	def setUp(self):
		LogCaptureTestCase.setUp(self)
		setUpMyTime()

	def tearDown(self):
		tearDownMyTime()
		LogCaptureTestCase.tearDown(self)

	def testFixedOffsetAndAbbreviations(self):
		dt = datetime.datetime(2005, 1, 23, 15, 0)
		# the offset of a fixed zone must not depend on the date:
		for name, off in (
			('UTC', 0), ('GMT', 0), ('Z', 0),
			('UTC+0200', 120), ('GMT-0100', -60),
			('+0100', 60), ('-0430', -270),
			('CET', 60), ('CEST', 120),
			('CET+0130', 150), ('CEST-01', 60),
		):
			tz = validateTimeZone(name)
			self.assertEqual(tz.getOffset(dt), off, name)
			# winter and summer must be identical:
			self.assertEqual(tz.getOffset(datetime.datetime(2005, 7, 23, 15, 0)), off, name)
			self.assertIsInstance(tz, FixedOffsetTimeZone)
			self.assertEqual(str(tz), name)
		# None is passthrough:
		self.assertIsNone(validateTimeZone(None))
		self.assertIsNone(getTimeZone(None))

	def testInvalidTimeZone(self):
		for bad in ('WRONG-TZ', 'Europe/No_Such_Place', 'Foo/Bar/Baz/Quux', 3.14):
			self.assertRaises(ValueError, validateTimeZone, bad)

	def testIntegerAndObjectInputs(self):
		# historical API used integer offsets (minutes):
		tz = getTimeZone(120)
		self.assertEqual(tz.getOffset(datetime.datetime.now()), 120)
		# TimeZone instances pass through and compare against int offsets:
		self.assertEqual(getTimeZone('UTC+0200'), 120)
		self.assertNotEqual(getTimeZone('UTC'), 120)
		# zone2offset accepts int, str, tuple and TimeZone:
		dt = datetime.datetime(2005, 1, 23, 15, 0)
		self.assertEqual(zone2offset(120, dt), 120)
		self.assertEqual(zone2offset('UTC+0200', dt), 120)
		self.assertEqual(zone2offset(('CET', None), dt), 60)
		self.assertEqual(zone2offset(('', '+0100'), dt), 60)
		self.assertEqual(zone2offset(getTimeZone('UTC'), dt), 0)
		self.assertIsNone(zone2offset(None, dt))

	@unittest.skipUnless(HAS_IANA, "zoneinfo/pytz and tz database required")
	def testIANAZoneOffsetPerDate(self):
		tz = validateTimeZone(IANA_ZONE)
		self.assertIsInstance(tz, IANATimeZone)
		self.assertEqual(tz.name, IANA_ZONE)
		# CET in winter (UTC+1), CEST in summer (UTC+2) - same local time,
		# different offset, computed per log line date:
		self.assertEqual(tz.getOffset(datetime.datetime(2005, 1, 23, 15, 0)), 60)
		self.assertEqual(tz.getOffset(datetime.datetime(2005, 7, 23, 15, 0)), 120)
		# negative-offset zone:
		ny = validateTimeZone('America/New_York')
		self.assertEqual(ny.getOffset(datetime.datetime(2024, 1, 23, 15, 0)), -300)
		self.assertEqual(ny.getOffset(datetime.datetime(2024, 7, 23, 15, 0)), -240)

	@unittest.skipUnless(HAS_IANA, "zoneinfo/pytz and tz database required")
	def testDSTAmbiguousAndGap(self):
		tz = getTimeZone(IANA_ZONE)
		# fall-back 2024-10-27 02:30 occurs twice in Berlin:
		amb = datetime.datetime(2024, 10, 27, 2, 30)
		# default fold=0 -> first occurrence CEST (UTC+2) -> 00:30 UTC:
		self.assertEqual(tz.getOffset(amb), 120)
		# fold=1 -> second occurrence CET (UTC+1) -> 01:30 UTC:
		self.assertEqual(tz.getOffset(amb.replace(fold=1)), 60)
		# spring-forward 2024-03-31 02:30 does not exist; fold selects an offset:
		gap = datetime.datetime(2024, 3, 31, 2, 30)
		self.assertIn(tz.getOffset(gap), (60, 120))

	def testLocalTimeZone(self):
		tz = getLocalTimeZone()
		self.assertIsInstance(tz, LocalTimeZone)
		# aliases resolve to the local zone too:
		for alias in ('local', 'host', 'localtime', '/etc/localtime'):
			self.assertIsInstance(getTimeZone(alias), LocalTimeZone, alias)
		# offset must agree with datetime.timestamp() (which honors PEP 495
		# fold) for normal dates as well as an ambiguous DST time:
		for dt in (
			datetime.datetime(2005, 1, 23, 15, 0),
			datetime.datetime(2005, 7, 23, 15, 0),
			datetime.datetime(2024, 10, 27, 2, 30),
			datetime.datetime(2024, 10, 27, 2, 30, fold=1),
		):
			expect = int(round((calendar.timegm(dt.utctimetuple()) -
				dt.timestamp()) / 60.0))
			self.assertEqual(tz.getOffset(dt), expect, dt)

	def testCachedSingletons(self):
		# repeated lookups of the same name return the same wrapper:
		self.assertIs(getTimeZone('UTC+0200'), getTimeZone('UTC+0200'))
		if HAS_IANA:
			self.assertIs(getTimeZone(IANA_ZONE), getTimeZone(IANA_ZONE))

	def testPytzBackendFoldSemantics(self):
		# guard the pytz fall-back even when zoneinfo is installed:
		# an IANATimeZone may wrap a pytz tz object on Python < 3.9.
		if not tzmod._HAS_PYTZ:
			raise unittest.SkipTest('pytz not available')
		import pytz
		tz = IANATimeZone(IANA_ZONE, pytz.timezone(IANA_ZONE))
		winter = datetime.datetime(2005, 1, 23, 15, 0)
		summer = datetime.datetime(2005, 7, 23, 15, 0)
		self.assertEqual(tz.getOffset(winter), 60)
		self.assertEqual(tz.getOffset(summer), 120)
		# ambiguous repeated time: fold=0 (DST occurrence) vs fold=1:
		amb = datetime.datetime(2024, 10, 27, 2, 30)
		self.assertEqual(tz.getOffset(amb), 120)
		self.assertEqual(tz.getOffset(amb.replace(fold=1)), 60)


class DateDetectorTimeZoneTest(LogCaptureTestCase):

	def setUp(self):
		LogCaptureTestCase.setUp(self)
		setUpMyTime()

	def tearDown(self):
		tearDownMyTime()
		LogCaptureTestCase.tearDown(self)

	def _detector(self, pattern='^%ExY-%Exm-%Exd %H:%M:%S(?: ?%Exz)?'):
		dd = DateDetector()
		dd.appendTemplate(pattern)
		return dd

	def testDefaultNamedZonePerLineOffset(self):
		dd = self._detector()
		dd.default_tz = IANA_ZONE if HAS_IANA else 'UTC'
		if not HAS_IANA: # pragma: no cover
			raise unittest.SkipTest('no IANA tz database available')
		# 15:00 local in winter -> 14:00 UTC (CET):
		ts, _ = dd.getTime("2005-01-23 15:00:00")
		self.assertEqual(_utc(ts), datetime.datetime(2005, 1, 23, 14, 0))
		# 15:00 local in summer -> 13:00 UTC (CEST):
		ts, _ = dd.getTime("2005-07-23 15:00:00")
		self.assertEqual(_utc(ts), datetime.datetime(2005, 7, 23, 13, 0))

	def testExplicitZoneWinsOverDefault(self):
		dd = self._detector()
		if HAS_IANA:
			dd.default_tz = IANA_ZONE
		else:
			dd.default_tz = 'UTC+0100'
		# explicit GMT overrides the default zone:
		ts, _ = dd.getTime("2005-01-23 15:00:00 GMT")
		self.assertEqual(_utc(ts), datetime.datetime(2005, 1, 23, 15, 0))
		# explicit numeric offset wins:
		ts, _ = dd.getTime("2005-01-23 15:00:00 +0945")
		self.assertEqual(_utc(ts), datetime.datetime(2005, 1, 23, 5, 15))
		# without explicit zone the default applies:
		ts, _ = dd.getTime("2005-01-23 15:00:00")
		self.assertEqual(_utc(ts), datetime.datetime(2005, 1, 23, 14, 0))

	@unittest.skipUnless(HAS_IANA, "zoneinfo/pytz and tz database required")
	def testDSTSwitchThroughDetector(self):
		dd = self._detector()
		dd.default_tz = IANA_ZONE
		# ambiguous repeated local time (fold=0, first/CEST occurrence):
		ts, _ = dd.getTime("2024-10-27 02:30:00")
		self.assertEqual(_utc(ts), datetime.datetime(2024, 10, 27, 0, 30))
		# non-existent local time (spring-forward gap): the timestamp must be
		# well-formed using one of the two offsets around the switch:
		ts, _ = dd.getTime("2024-03-31 02:30:00")
		self.assertIn(_utc(ts), (
			datetime.datetime(2024, 3, 31, 1, 30),
			datetime.datetime(2024, 3, 31, 0, 30),
		))

	def testLocalZoneDetector(self):
		dd = self._detector()
		dd.default_tz = 'local'
		naive = datetime.datetime(2005, 1, 23, 15, 0)
		ts, _ = dd.getTime("2005-01-23 15:00:00")
		self.assertEqual(int(ts), int(time.mktime(naive.timetuple())))

	def testYearLessRolloverWithNamedZone(self):
		# "now" is Sun Aug 14 12:00:00 CEST 2005 (test framework):
		dd = DateDetector()
		dd.appendTemplate(r'{^LN-BEG}%b %d %H:%M:%S')
		dd.default_tz = IANA_ZONE if HAS_IANA else 'local'
		# same month, still today (CEST, UTC+2):
		ts, _ = dd.getTime("Aug 14 12:00:00 host sshd: fail")
		self.assertEqual(_utc(ts), datetime.datetime(2005, 8, 14, 10, 0))
		# previous day rollover at midnight:
		ts, _ = dd.getTime("Aug 13 23:30:00 host sshd: fail")
		self.assertEqual(_utc(ts), datetime.datetime(2005, 8, 13, 21, 30))
		# previous year rollover (winter date, CET UTC+1):
		ts, _ = dd.getTime("Dec 31 23:00:00 host sshd: fail")
		self.assertEqual(_utc(ts), datetime.datetime(2004, 12, 31, 22, 0))

	def testSetterRejectsUnknownZone(self):
		dd = DateDetector()
		self.assertRaises(ValueError, setattr, dd, 'default_tz', 'Not/AZone')
		dd.default_tz = None
		self.assertIsNone(dd.default_tz)

	@unittest.skipUnless(HAS_IANA, "zoneinfo/pytz and tz database required")
	def testSeekToTimeAcrossDST(self):
		# a log spanning the 2024 spring-forward switch, one line per hour:
		fname = tempfile.mktemp(prefix='tmp_fail2ban_tz', suffix='.log')
		base = datetime.datetime(2024, 3, 30, 0, 0)
		with open(fname, 'w') as f:
			for i in range(72):
				dt = base + datetime.timedelta(hours=i)
				f.write("%s fail for host 192.0.2.%d\n" % (
					dt.strftime('%Y-%m-%d %H:%M:%S'), i % 200 + 1))
		flt = FileFilter(None)
		flt.checkFindTime = False
		flt.setLogTimeZone(IANA_ZONE)
		flt.setDatePattern('^%Y-%m-%d %H:%M:%S')
		try:
			fc = FileContainer(fname, flt.getLogEncoding())
			fc.open()
			try:
				# target: local 2024-03-31 05:00 Berlin = 03:00 UTC (CEST, +2):
				target = datetime.datetime(2024, 3, 31, 5, 0).replace(
					tzinfo=ZoneInfo(IANA_ZONE)).timestamp()
				flt.seekToTime(fc, target)
				line = fc.readline()
				self.assertIsNotNone(line)
				match = flt.dateDetector.matchTime(line)
				self.assertIsNotNone(match[0])
				ts = flt.dateDetector.getTime(
					line[match[0].start():match[0].end()], match)[0]
				# the seek must land on/after the target, honoring the +2 offset:
				self.assertGreaterEqual(ts, target - 1)
				self.assertEqual(_utc(ts), datetime.datetime(2024, 3, 31, 3, 0))
			finally:
				fc.close()
		finally:
			os.unlink(fname)
