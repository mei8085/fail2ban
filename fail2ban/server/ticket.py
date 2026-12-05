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

# Author: Cyril Jaquier
# 

__author__ = "Cyril Jaquier"
__copyright__ = "Copyright (c) 2004 Cyril Jaquier"
__license__ = "GPL"

from ..helpers import getLogger
from .ipdns import IPAddr
from .mytime import MyTime

# Gets the instance of the logger.
logSys = getLogger(__name__)


class ActionStatus(object):
	"""Per-action delivery state of a ticket for one operation phase.

	A phase is either ``ban`` or ``unban``.  For every action participating
	in the phase the outcome of the last dispatch is recorded as one of
	:data:`PENDING`, :data:`SUCCESS`, :data:`FAILED` or :data:`SKIPPED`,
	together with the number of attempts and the last error message.

	The tracker is the single source of truth used by the actions thread to
	re-dispatch only actions which have not succeeded yet; actions already
	reported as successful are never sent again (neither for a ban nor for
	an unban).  It is JSON-serializable (see :meth:`to_dict`) so the state
	can be persisted in the database and restored together with a ticket
	after a restart.
	"""

	## operation phases (kept separate so a partial ban never masks an
	## independent unban state and vice versa):
	BAN = 'ban'
	UNBAN = 'unban'
	PHASES = (BAN, UNBAN)

	## delivery states:
	PENDING = 'pending'	# dispatch not (yet) completed in the current round
	SUCCESS = 'success'	# last dispatch completed without an error
	FAILED = 'failed'		# last dispatch raised or the action command failed
	SKIPPED = 'skipped'	# dispatch intentionally not performed (e.g. norestored)

	__slots__ = ('_state', '_attempts', '_error')

	def __init__(self, data=None):
		# {phase: {action: state string}}
		self._state = dict((phase, {}) for phase in self.PHASES)
		# {phase: {action: number of completed dispatch attempts}}
		self._attempts = dict((phase, {}) for phase in self.PHASES)
		# {phase: {action: last error message}}
		self._error = dict((phase, {}) for phase in self.PHASES)
		if data:
			self.update(data)

	def _checkPhase(self, phase):
		if phase not in self.PHASES:
			raise ValueError("unknown action phase %r" % (phase,))
		return phase

	def mark(self, phase, action, state, error=None):
		"""Record the outcome of one dispatch attempt of `action` in `phase`."""
		self._checkPhase(phase)
		self._state[phase][action] = state
		if state in (self.SUCCESS, self.FAILED):
			self._attempts[phase][action] = self._attempts[phase].get(action, 0) + 1
		if error is not None:
			self._error[phase][action] = str(error)
		elif state == self.SUCCESS:
			self._error[phase].pop(action, None)

	def begin(self, phase, actions):
		"""Mark the given actions as pending before a (re-)dispatch round.

		This is used for a re-ban round (e.g. after a ban epoch change): the
		selected actions must be re-confirmed even if their previous state was
		success.  Attempt counters and errors are retained.
		"""
		self._checkPhase(phase)
		for action in actions:
			self._state[phase][action] = self.PENDING
			self._error[phase].pop(action, None)

	def reset(self, phase, actions=()):
		"""Replace the whole phase state with pending records for `actions`.

		Used when a recovery (restored) ticket is re-applied to the current
		set of actions, so state of actions removed since the ban was
		originally persisted does not linger.
		"""
		self._checkPhase(phase)
		self._state[phase] = dict((action, self.PENDING) for action in actions)
		self._attempts[phase] = dict((action, 0) for action in actions)
		self._error[phase] = {}
		return self

	def get(self, phase, action):
		"""Return the state record of one action or ``None`` if unknown."""
		self._checkPhase(phase)
		if self._state[phase].get(action) is None:
			return None
		return {
			'status': self._state[phase][action],
			'attempts': self._attempts[phase].get(action, 0),
			'error': self._error[phase].get(action),
		}

	def status(self, phase, action):
		"""Return just the state string of one action (or ``None``)."""
		return self._state[self._checkPhase(phase)].get(action)

	def actions(self, phase, states=None):
		"""List action names of the phase, optionally filtered by state(s)."""
		self._checkPhase(phase)
		if states is None:
			return list(self._state[phase])
		if isinstance(states, str):
			states = (states,)
		states = set(states)
		return [name for name, state in self._state[phase].items()
			if state in states]

	def succeeded_actions(self, phase):
		return self.actions(phase, self.SUCCESS)

	def failed_actions(self, phase):
		return self.actions(phase, self.FAILED)

	def pending_actions(self, phase):
		return self.actions(phase, self.PENDING)

	def todo_actions(self, phase):
		"""Actions which still need a (re-)dispatch: failed or left pending."""
		return self.actions(phase, (self.FAILED, self.PENDING))

	def is_complete(self, phase, actions=None):
		"""True if every given action (or every tracked action) is done.

		Successful and intentionally skipped actions count as completed.
		"""
		self._checkPhase(phase)
		if actions is None:
			actions = self._state[phase]
		for action in actions:
			if self._state[phase].get(action) not in (self.SUCCESS, self.SKIPPED):
				return False
		return True

	def summary(self, phase):
		"""Aggregate delivery state of a phase.

		Returns one of ``unknown`` (no action tracked), ``pending`` (all
		actions pending), ``success`` (all succeeded or skipped), ``failed``
		(all failed) or ``partial`` (mixed outcomes - the typical partial
		success case).
		"""
		self._checkPhase(phase)
		states = list(self._state[phase].values())
		if not states:
			return 'unknown'
		if all(s in (self.SUCCESS, self.SKIPPED) for s in states):
			return self.SUCCESS
		if all(s == self.FAILED for s in states):
			return self.FAILED
		if all(s == self.PENDING for s in states):
			return self.PENDING
		return 'partial'

	def to_dict(self):
		"""Serialize the tracker to a JSON-safe nested dictionary."""
		return dict((phase, dict((action, self.get(phase, action))
			for action in self._state[phase])) for phase in self.PHASES)

	def update(self, data):
		"""Hydrate the tracker from :meth:`to_dict` output or DB records."""
		if not data:
			return self
		for phase in self.PHASES:
			phaseData = data.get(phase) or {}
			for action, rec in phaseData.items():
				if isinstance(rec, dict):
					self._state[phase][action] = rec.get('status', self.PENDING)
					self._attempts[phase][action] = int(rec.get('attempts') or 0)
					err = rec.get('error')
					if err is not None:
						self._error[phase][action] = err
				else:
					self._state[phase][action] = rec
		return self

	def __repr__(self):
		return "%s(%r)" % (self.__class__.__name__, self.to_dict())


class Ticket(object):
	__slots__ = ('_id', '_flags', '_banCount', '_banTime', '_time', '_data', '_retry', '_lastReset', '_actionStatus')

	MAX_TIME = 0X7FFFFFFFFFFF ;# 4461763-th year
	
	RESTORED = 0x01
	BANNED   = 0x08

	def __init__(self, ip=None, time=None, matches=None, data={}, ticket=None):
		"""Ticket constructor

		@param ip the IP address
		@param time the ban time
		@param matches (log) lines caused the ticket
		"""

		self.setID(ip)
		self._flags = 0;
		self._banCount = 0;
		self._banTime = None;
		self._time = time if time is not None else MyTime.time()
		## per-action delivery state for ban/unban phases:
		self._actionStatus = ActionStatus()
		self._data = {'matches': matches or [], 'failures': 0}
		if data is not None:
			for k,v in data.items():
				if v is not None:
					self._data[k] = v
		if ticket:
			# ticket available - copy whole information from ticket:
			self.update(ticket)
			#self.__dict__.update(i for i in ticket.__dict__.iteritems() if i[0] in self.__dict__)

	def __str__(self):
		return "%s: ip=%s time=%s bantime=%s bancount=%s #attempts=%d matches=%r" % \
				 (self.__class__.__name__.split('.')[-1], self._id, self._time,
					self._banTime, self._banCount,
					self._data['failures'], self._data.get('matches', []))

	def __repr__(self):
		return str(self)

	def __eq__(self, other):
		try:
			return self._id == other._id and \
				round(self._time, 2) == round(other._time, 2) and \
				self._data == other._data
		except AttributeError:
			return False

	def update(self, ticket):
		for n in ticket.__slots__:
			v = getattr(ticket, n, None)
			if v is not None:
				setattr(self, n, v)

	def setID(self, value):
		# guarantee using IPAddr instead of unicode, str for the IP
		if isinstance(value, str):
			value = IPAddr(value)
		self._id = value
	
	def getID(self):
		return self._id
	
	def getIP(self):
		return self._data.get('ip', self._id)
	
	def setTime(self, value):
		self._time = value
	
	def getTime(self):
		return self._time

	def setBanTime(self, value):
		self._banTime = value

	def getBanTime(self, defaultBT=None):
		return (self._banTime if self._banTime is not None else defaultBT)

	def setBanCount(self, value, always=False):
		if always or value > self._banCount:
			self._banCount = value

	def incrBanCount(self, value=1):
		self._banCount += value

	def getBanCount(self):
		return self._banCount;

	def getEndOfBanTime(self, defaultBT=None):
		bantime = (self._banTime if self._banTime is not None else defaultBT)
		# permanent
		if bantime == -1:
			return Ticket.MAX_TIME
		# unban time (end of ban):
		return self._time + bantime

	def isTimedOut(self, time, defaultBT=None):
		bantime = (self._banTime if self._banTime is not None else defaultBT)
		# permanent
		if bantime == -1:
			return False
		# timed out
		return (time > self._time + bantime)

	def setAttempt(self, value):
		self._data['failures'] = value
	
	def getAttempt(self):
		return self._data['failures']

	def setMatches(self, matches):
		if matches:
			self._data['matches'] = matches
		else:
			try:
				del self._data['matches']
			except KeyError:
				pass

	def getMatches(self):
		return [(line if not isinstance(line, (list, tuple)) else "".join(line)) \
			for line in self._data.get('matches', ())]

	@property
	def restored(self):
		return self._flags & Ticket.RESTORED
	@restored.setter
	def restored(self, value):
		if value:
			self._flags |= Ticket.RESTORED
		else:
			self._flags &= ~(Ticket.RESTORED)
	
	@property
	def banned(self):
		return self._flags & Ticket.BANNED
	@banned.setter
	def banned(self, value):
		if value:
			self._flags |= Ticket.BANNED
		else:
			self._flags &= ~(Ticket.BANNED)

	def setData(self, *args, **argv):
		# if overwrite - set data and filter None values:
		if len(args) == 1:
			# todo: if support >= 2.7 only:
			# self._data = {k:v for k,v in args[0].iteritems() if v is not None}
			self._data = dict([(k,v) for k,v in args[0].items() if v is not None])
		# add k,v list or dict (merge):
		elif len(args) == 2:
			self._data.update((args,))
		elif len(args) > 2:
			self._data.update((k,v) for k,v in zip(*[iter(args)]*2))
		if len(argv):
			self._data.update(argv)
		# filter (delete) None values:
		# todo: if support >= 2.7 only:
		# self._data = {k:v for k,v in self._data.iteritems() if v is not None}
		self._data = dict([(k,v) for k,v in self._data.items() if v is not None])
	
	def getData(self, key=None, default=None):
		# return whole data dict:
		if key is None:
			return self._data
		# return default if not exists:
		if not self._data:
			return default
		if not isinstance(key,(str,type(None),int,float,bool,complex)):
			# return filtered by lambda/function:
			if callable(key):
				# todo: if support >= 2.7 only:
				# return {k:v for k,v in self._data.iteritems() if key(k)}
				return dict([(k,v) for k,v in self._data.items() if key(k)])
			# return filtered by keys:
			if hasattr(key, '__iter__'):
				# todo: if support >= 2.7 only:
				# return {k:v for k,v in self._data.iteritems() if k in key}
				return dict([(k,v) for k,v in self._data.items() if k in key])
		# return single value of data:
		return self._data.get(key, default)

	@property
	def banEpoch(self):
		return getattr(self, '_banEpoch', 0)
	@banEpoch.setter
	def banEpoch(self, value):
		self._banEpoch = value

	@property
	def actionStatus(self):
		"""The :class:`ActionStatus` tracker with per-action delivery state."""
		return self._actionStatus


class FailTicket(Ticket):

	def __init__(self, ip=None, time=None, matches=None, data={}, ticket=None):
		# this class variables:
		self._firstTime = None
		self._retry = 1
		# create/copy using default ticket constructor:
		Ticket.__init__(self, ip, time, matches, data, ticket)
		# init:
		if not isinstance(ticket, FailTicket):
			self._firstTime = time if time is not None else self.getTime()
			self._retry = self._data.get('failures', 1)

	def setRetry(self, value):
		""" Set artificial retry count, normally equal failures / attempt,
		used in incremental features (BanTimeIncr) to increase retry count for bad IPs
		"""
		self._retry = value
		if not self._data['failures']:
			self._data['failures'] = 1
		if not value:
			self._data['failures'] = 0
			self._data['matches'] = []

	def getRetry(self):
		""" Returns failures / attempt count or
		artificial retry count increased for bad IPs
		"""
		return self._retry

	def adjustTime(self, time, maxTime):
		""" Adjust time of ticket and current attempts count considering given maxTime
		as estimation from rate by previous known interval (if it exceeds the findTime)
		"""
		if time > self._time:
			# expand current interval and attempts count (considering maxTime):
			if self._firstTime < time - maxTime:
				# adjust retry calculated as estimation from rate by previous known interval:
				self._retry = int(round(self._retry / float(time - self._firstTime) * maxTime))
				self._firstTime = time - maxTime
			# last time of failure:
			self._time = time

	def inc(self, matches=None, attempt=1, count=1):
		self._retry += count
		self._data['failures'] += attempt
		if matches:
			# we should duplicate "matches", because possibly referenced to multiple tickets:
			if self._data['matches']:
				self._data['matches'] = self._data['matches'] + matches
			else:
				self._data['matches'] = matches

	@staticmethod
	def wrap(o):
		o.__class__ = FailTicket
		return o

##
# Ban Ticket.
#
# This class extends the Ticket class. It is mainly used by the BanManager.

class BanTicket(FailTicket):
	
	@staticmethod
	def wrap(o):
		o.__class__ = BanTicket
		return o
