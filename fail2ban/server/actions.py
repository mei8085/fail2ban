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

import logging
import os
import sys
import time
from threading import RLock
try:
	from collections.abc import Mapping
except ImportError:
	from collections import Mapping
from collections import OrderedDict

from .banmanager import BanManager, BanTicket
from .ticket import ActionStatus
from .ipdns import IPAddr
from .jailthread import JailThread
from .action import ActionBase, CommandAction, CallingMap
from .mytime import MyTime
from .observer import Observers
from .utils import Utils
from ..helpers import getLogger

# Gets the instance of the logger.
logSys = getLogger(__name__)


class Actions(JailThread, Mapping):
	"""Handles jail actions.

	This class handles the actions of the jail. Creation, deletion or to
	actions must be done through this class. This class is based on the
	Mapping type, and the `add` method must be used to add new actions.
	This class also starts and stops the actions, and fetches bans from
	the jail executing these bans via the actions.

	Parameters
	----------
	jail: Jail
		The jail of which the actions belongs to.

	Attributes
	----------
	daemon
	ident
	name
	status
	active : bool
		Control the state of the thread.
	idle : bool
		Control the idle state of the thread.
	sleeptime : int
		The time the thread sleeps for in the loop.
	"""

	def __init__(self, jail):
		JailThread.__init__(self, name="f2b/a."+jail.name)
		## The jail which contains this action.
		self._jail = jail
		self._actions = OrderedDict()
		## The ban manager.
		self.banManager = BanManager()
		self.banEpoch = 0
		self.__lastConsistencyCheckTM = 0
		## Precedence of ban (over unban), so max number of tickets banned (to call an unban check):
		self.banPrecedence = 10
		## Max count of outdated tickets to unban per each __checkUnBan operation:
		self.unbanMaxCount = self.banPrecedence * 2
		## Per-action delivery tracking: the per-ticket ActionStatus holds the
		## state of every action dispatch; additionally keep tickets whose
		## unban delivery still has failed actions (they were already removed
		## from the ban manager by the expiry/removal flow) for later re-dispatch:
		self.__actionStatusLock = RLock()
		self.__pendingUnBan = OrderedDict()
		## Minimum interval (seconds) between automatic failed-action retry sweeps:
		self.actionRetryInterval = 3
		self.__lastActionRetryTM = 0

	@staticmethod
	def _load_python_module(pythonModule):
		mod = Utils.load_python_module(pythonModule)
		if not hasattr(mod, "Action"): # pragma: no cover
			raise RuntimeError(
				"%s module does not have 'Action' class" % pythonModule)
		elif not issubclass(mod.Action, ActionBase): # pragma: no cover
			raise RuntimeError(
				"%s module %s does not implement required methods" % (
					pythonModule, mod.Action.__name__))
		return mod


	def add(self, name, pythonModule=None, initOpts=None, reload=False):
		"""Adds a new action.

		Add a new action if not already present, defaulting to standard
		`CommandAction`, or specified Python module.

		Parameters
		----------
		name : str
			The name of the action.
		pythonModule : str, optional
			Path to Python file which must contain `Action` class.
			Default None, which means `CommandAction` is used.
		initOpts : dict, optional
			Options for Python Action, used as keyword arguments for
			initialisation. Default None.

		Raises
		------
		ValueError
			If action name already exists.
		RuntimeError
			If external Python module does not have `Action` class
			or does not implement necessary methods as per `ActionBase`
			abstract class.
		"""
		# Check is action name already exists
		if name in self._actions:
			if not reload:
				raise ValueError("Action %s already exists" % name)
			# keep existing action (no new instance, no start/stop), don't execute reload
			# right now, reload after all parameters are actualized:
			action = self._actions[name]
			if hasattr(action, 'clearAllParams'):
				action.clearAllParams()
			self._reload_actions[name] = (False, initOpts)
			return
		## Create new action:
		if pythonModule is None:
			action = CommandAction(self._jail, name)
		else:
			customActionModule = self._load_python_module(pythonModule)
			action = customActionModule.Action(self._jail, name, **initOpts)
		self._actions[name] = action
		if reload:
			self._reload_actions[name] = (True, initOpts)
	def reload(self, begin=True):
		""" Begin or end of reloading resp. refreshing of all parameters
		"""
		if begin:
			self._reload_actions = dict()
		else:
			if hasattr(self, '_reload_actions'):
				# reload actions after all parameters set via stream:
				for name, (startNewAct, initOpts) in self._reload_actions.items():
					if name in self._actions:
						if startNewAct:
							try:
								self._actions[name].start()
							except Exception as e:
								logSys.error("Failed to start jail '%s' action '%s': %s",
									self._jail.name, name, e,
									exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
						elif hasattr(self._actions[name], 'reload'):
							self._actions[name].reload(**(initOpts if initOpts else {}))
						else:
							logSys.info("Jail '%s' action '%s' does not support reload, changed "
								"parameters take effect after restart of the jail", self._jail.name, name)
				# remove obsolete actions (untouched by reload process):
				delacts = OrderedDict((name, action) for name, action in self._actions.items()
					if name not in self._reload_actions)
				if len(delacts):
					# unban all tickets using removed actions only:
					self.__flushBan(db=False, actions=delacts, stop=True)
					# stop and remove it:
					self.stopActions(actions=delacts)
				delattr(self, '_reload_actions')

	def __getitem__(self, name):
		try:
			return self._actions[name]
		except KeyError:
			raise KeyError("Invalid Action name: %s" % name)

	def __delitem__(self, name):
		try:
			del self._actions[name]
		except KeyError:
			raise KeyError("Invalid Action name: %s" % name)

	def __iter__(self):
		return iter(self._actions)

	def __len__(self):
		return len(self._actions)

	def __eq__(self, other): # Required for Threading
		return False

	def __hash__(self): # Required for Threading
		return id(self)

	##
	# Set the ban time.
	#
	# @param value the time
	
	def setBanTime(self, value):
		value = MyTime.str2seconds(value)
		self.banManager.setBanTime(value)
		logSys.info("  banTime: %s" % value)
	
	##
	# Get the ban time.
	#
	# @return the time
	
	def getBanTime(self):
		return self.banManager.getBanTime()

	def getBanned(self, ids):
		lst = self.banManager.getBanList()
		if not ids:
			return lst
		if len(ids) == 1:
			return 1 if ids[0] in lst else 0
		return [1 if ip in lst else 0 for ip in ids]

	def getBanList(self, withTime=False):
		"""Returns the list of banned IP addresses.

		Returns
		-------
		list
			The list of banned IP addresses.
		"""
		return self.banManager.getBanList(ordered=True, withTime=withTime)

	def addBannedIP(self, ip):
		"""Ban an IP or list of IPs."""
		unixTime = MyTime.time()

		if isinstance(ip, list):
			# Multiple IPs:
			tickets = (BanTicket(ip, unixTime) for ip in ip)
		else:
			# Single IP:
			tickets = (BanTicket(ip, unixTime),)

		return self.__checkBan(tickets)

	def removeBannedIP(self, ip=None, db=True, ifexists=False):
		"""Removes banned IP calling actions' unban method

		Remove a banned IP now, rather than waiting for it to expire,
		even if set to never expire.

		Parameters
		----------
		ip : list, str, IPAddr or None
			The IP address (or multiple IPs as list) to unban or all IPs if None

		Raises
		------
		ValueError
			If `ip` is not banned
		"""
		# Unban all?
		if ip is None:
			return self.__flushBan(db)
		# Multiple IPs:
		if isinstance(ip, (list, tuple)):
			missed = []
			cnt = 0
			for i in ip:
				try:
					cnt += self.removeBannedIP(i, db, ifexists)
				except ValueError:
					if not ifexists:
						missed.append(i)
			if missed:
				raise ValueError("not banned: %r" % missed)
			return cnt
		# Single IP:
		# Always delete ip from database (also if currently not banned)
		if db and self._jail.database is not None:
			self._jail.database.delBan(self._jail, ip)
		# Find the ticket with the IP.
		ticket = self.banManager.getTicketByID(ip)
		if ticket is None:
			# A previous unban may have failed and the ticket was detached
			# from the ban manager but is kept for re-dispatch of its actions:
			with self.__actionStatusLock:
				ticket = self.__pendingUnBan.get(ip)
				if ticket is None and not isinstance(ip, IPAddr):
					try:
						ticket = self.__pendingUnBan.get(IPAddr(ip))
					except Exception:
						ticket = None
		if ticket is not None:
			# Unban the IP.
			self.__unBan(ticket)
		else:
			# Multiple IPs by subnet or dns:
			if not isinstance(ip, IPAddr):
				ipa = IPAddr(ip)
				if not ipa.isSingle: # subnet (mask/cidr) or raw (may be dns/hostname):
					ips = list(filter(ipa.contains, self.banManager.getBanList()))
					if ips:
						return self.removeBannedIP(ips, db, ifexists)
			# not found:
			msg = "%s is not banned" % ip
			logSys.log(logging.MSG, msg)
			if ifexists:
				return 0
			raise ValueError(msg)
		return 1


	def stopActions(self, actions=None):
		"""Stops the actions in reverse sequence (optionally filtered)
		"""
		if actions is None:
			actions = self._actions
		for name, action in reversed(list(actions.items())):
			try:
				action.stop()
			except Exception as e:
				logSys.error("Failed to stop jail '%s' action '%s': %s",
					self._jail.name, name, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
			del self._actions[name]
			logSys.debug("%s: action %s terminated", self._jail.name, name)


	def run(self):
		"""Main loop for Threading.

		This function is the main loop of the thread. It checks the jail
		queue and executes commands when an IP address is banned.

		Returns
		-------
		bool
			True when the thread exits nicely.
		"""
		cnt = 0
		for name, action in self._actions.items():
			try:
				action.start()
			except Exception as e:
				logSys.error("Failed to start jail '%s' action '%s': %s",
					self._jail.name, name, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
		while self.active:
			try:
				if self.idle:
					logSys.debug("Actions: enter idle mode")
					Utils.wait_for(lambda: not self.active or not self.idle,
						lambda: False, self.sleeptime)
					logSys.debug("Actions: leave idle mode")
					continue
				# wait for ban (stop if gets inactive, pending ban or unban):
				bancnt = 0
				wt = min(self.sleeptime, self.banManager._nextUnbanTime - MyTime.time())
				logSys.log(5, "Actions: wait for pending tickets %s (default %s)", wt, self.sleeptime)
				if Utils.wait_for(lambda: not self.active or self._jail.hasFailTickets, wt):
					bancnt = self.__checkBan()
					cnt += bancnt
				# unban if nothing is banned not later than banned tickets >= banPrecedence
				if not bancnt or cnt >= self.banPrecedence:
					if self.active:
						# let shrink the ban list faster
						bancnt *= 2
						logSys.log(5, "Actions: check-unban %s, bancnt %s, max: %s", bancnt if bancnt and bancnt < self.unbanMaxCount else self.unbanMaxCount, bancnt, self.unbanMaxCount)
						self.__checkUnBan(bancnt if bancnt and bancnt < self.unbanMaxCount else self.unbanMaxCount)
						# re-dispatch actions whose last delivery failed (throttled):
						self.__checkActionRetry()
					cnt = 0
			except Exception as e: # pragma: no cover
				logSys.error("[%s] unhandled error in actions thread: %s",
					self._jail.name, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)

		self.__flushBan(stop=True)
		self.stopActions()
		return True

	class ActionInfo(CallingMap):

		CM_REPR_ITEMS = ("fid", "raw-ticket")

		AI_DICT = {
			"ip":				lambda self: self.__ticket.getIP(),
			"family":   lambda self: self['ip'].familyStr,
			"ip-rev":		lambda self: self['ip'].getPTR(''),
			"ip-host":	lambda self: self['ip'].getHost(),
			"fid":			lambda self: self.__ticket.getID(),
			"failures":	lambda self: self.__ticket.getAttempt(),
			"time":			lambda self: self.__ticket.getTime(),
			"bantime":  lambda self: self._getBanTime(),
			"bancount":  lambda self: self.__ticket.getBanCount(),
			"matches":	lambda self: "\n".join(self.__ticket.getMatches()),
			# to bypass actions, that should not be executed for restored tickets
			"restored":	lambda self: (1 if self.__ticket.restored else 0),
			# extra-interpolation - all match-tags (captured from the filter):
			"F-*":			lambda self, tag=None: self.__ticket.getData(tag),
			# merged info:
			"ipmatches":			lambda self: "\n".join(self._mi4ip(True).getMatches()),
			"ipjailmatches":	lambda self: "\n".join(self._mi4ip().getMatches()),
			"ipfailures":			lambda self: self._mi4ip(True).getAttempt(),
			"ipjailfailures":	lambda self: self._mi4ip().getAttempt(),
			# raw ticket info:
			"raw-ticket":			lambda self: repr(self.__ticket),
			# jail info:
			"jail.name":         lambda self: self.__jail.name,
			"jail.banned":       lambda self: self.__jail.actions.banManager.size(),
			"jail.banned_total": lambda self: self.__jail.actions.banManager.getBanTotal(),
			"jail.found":        lambda self: self.__jail.filter.failManager.size(),
			"jail.found_total":  lambda self: self.__jail.filter.failManager.getFailTotal()
		}

		__slots__ = CallingMap.__slots__ + ('__ticket', '__jail', '__mi4ip')

		def __init__(self, ticket, jail=None, immutable=True, data=AI_DICT):
			self.__ticket = ticket
			self.__jail = jail
			self.storage = dict()
			self.immutable = immutable
			self.data = data
		
		def copy(self): # pragma: no cover
			return self.__class__(self.__ticket, self.__jail, self.immutable, self.data.copy())

		def _getBanTime(self):
			btime = self.__ticket.getBanTime()
			if btime is None: btime = self.__jail.actions.getBanTime()
			return int(btime)

		def _mi4ip(self, overalljails=False):
			"""Gets bans merged once, a helper for lambda(s), prevents stop of executing action by any exception inside.

			This function never returns None for ainfo lambdas - always a ticket (merged or single one)
			and prevents any errors through merging (to guarantee ban actions will be executed).
			[TODO] move merging to observer - here we could wait for merge and read already merged info from a database

			Parameters
			----------
			overalljails : bool
				switch to get a merged bans :
				False - (default) bans merged for current jail only
				True - bans merged for all jails of current ip address

			Returns
			-------
			BanTicket 
				merged or self ticket only
			"""
			if not hasattr(self, '__mi4ip'):
				self.__mi4ip = {}
			mi = self.__mi4ip
			idx = 'all' if overalljails else 'jail'
			if idx in mi:
				return mi[idx] if mi[idx] is not None else self.__ticket
			try:
				jail = self.__jail
				ip = self['ip']
				mi[idx] = None
				if not jail.database: # pragma: no cover
					return self.__ticket
				if overalljails:
					mi[idx] = jail.database.getBansMerged(ip=ip)
				else:
					mi[idx] = jail.database.getBansMerged(ip=ip, jail=jail)
			except Exception as e:
				logSys.error(
					"Failed to get %s bans merged, jail '%s': %s",
					idx, jail.name, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
			return mi[idx] if mi[idx] is not None else self.__ticket


	def _getActionInfo(self, ticket):
		if not ticket:
			ticket = BanTicket("", MyTime.time())
		aInfo = Actions.ActionInfo(ticket, self._jail)
		return aInfo

	def __getFailTickets(self, count=100):
		"""Generator to get maximal count failure tickets from fail-manager."""
		cnt = 0
		while cnt < count:
			ticket = self._jail.getFailTicket()
			if not ticket:
				break
			yield ticket
			cnt += 1

	def __checkBan(self, tickets=None):
		"""Check for IP address to ban.

		If tickets are not specified look in the jail queue for FailTicket. If a ticket is available,
		it executes the "ban" command and adds a ticket to the BanManager.

		Returns
		-------
		bool
			True if an IP address get banned.
		"""
		cnt = 0
		if not tickets:
			tickets = self.__getFailTickets(self.banPrecedence)
		rebanacts = None
		for ticket in tickets:

			bTicket = BanTicket.wrap(ticket)
			btime = ticket.getBanTime(self.banManager.getBanTime())
			ip = bTicket.getID()
			aInfo = self._getActionInfo(bTicket)
			reason = {}
			if self.banManager.addBanTicket(bTicket, reason=reason):
				cnt += 1
				# report ticket to observer, to check time should be increased and hereafter observer writes ban to database (asynchronous)
				if Observers.Main is not None and not bTicket.restored:
					Observers.Main.add('banFound', bTicket, self._jail, btime)
				logSys.notice("[%s] %sBan %s", self._jail.name, ('' if not bTicket.restored else 'Restore '), ip)
				# do actions :
				if bTicket.restored:
					# Recovery tickets are re-applied to the currently configured
					# actions (existing restore semantics); start their ban phase
					# from this action set so state of removed actions does not linger:
					bTicket.actionStatus.reset(ActionStatus.BAN, self._actions.keys())
				self.__dispatchBan(bTicket, aInfo)
				# after all actions are processed set banned flag:
				bTicket.banned = True
				if self.banEpoch: # be sure tickets always have the same ban epoch (default 0):
					bTicket.banEpoch = self.banEpoch
				# persist per-action delivery state - a ban row in the database
				# must not be read as "every backend applied the ban":
				self.__syncActionStates(bTicket, ActionStatus.BAN)
			else:
				if reason.get('expired', 0):
					logSys.info('[%s] Ignore %s, expired bantime', self._jail.name, ip)
					continue
				bTicket = reason.get('ticket', bTicket)
				# if already banned (otherwise still process some action)
				if bTicket.banned:
					# compare time of failure occurrence with time ticket was really banned:
					diftm = ticket.getTime() - bTicket.getTime()
					# log already banned with following level:
					#   DEBUG   - before 3 seconds - certain interval for it, because of possible latency by recognizing in backends, etc.
					#   NOTICE  - before 60 seconds - may still occur if action is slow, or very high load in backend,
					#   WARNING - after 60 seconds - very long time, something may be wrong
					ll = logging.DEBUG   if diftm < 3 \
					else logging.NOTICE  if diftm < 60 \
					else logging.WARNING
					logSys.log(ll, "[%s] %s already banned", self._jail.name, ip)
					# if long time after ban - do consistency check (something is wrong here):
					if bTicket.banEpoch == self.banEpoch and diftm > 3:
						# avoid too often checks:
						if not rebanacts and MyTime.time() > self.__lastConsistencyCheckTM + 3:
							self.__lastConsistencyCheckTM = MyTime.time()
							for action in self._actions.values():
								if hasattr(action, 'consistencyCheck'):
									action.consistencyCheck()
					# check epoch in order to reban it:
					if bTicket.banEpoch < self.banEpoch:
						if not rebanacts: rebanacts = dict(
							(name, action) for name, action in self._actions.items()
								if action.banEpoch > bTicket.banEpoch)
						cnt += self.__reBan(bTicket, actions=rebanacts)
					# a subsequent check of an already banned ticket is also a
					# chance to re-dispatch actions whose last delivery failed
					# (only failed/pending actions are touched):
					self.__checkActionRetry()
				else: # pragma: no cover - unexpected: ticket is not banned for some reasons - reban using all actions:
					cnt += self.__reBan(bTicket)
			# add ban to database moved to observer (should previously check not already banned 
			# and increase ticket time if "bantime.increment" set)
		if cnt:
			logSys.debug("Banned %s / %s, %s ticket(s) in %r", cnt, 
				self.banManager.getBanTotal(), self.banManager.size(), self._jail.name)
		return cnt

	def __reBan(self, ticket, actions=None, log=True):
		"""Repeat bans for the ticket.

		Executes the actions in order to reban the host given in the
		ticket. Per-action delivery state is recorded on the ticket so a
		failed reban (or actions left pending after an aborted round) can
		be re-dispatched by :meth:`retryFailedActions` without touching
		actions that already succeeded.

		Parameters
		----------
		ticket : Ticket
			Ticket to reban
		"""
		actions = actions or self._actions
		ip = ticket.getID()
		aInfo = self._getActionInfo(ticket)
		if log:
			logSys.notice("[%s] Reban %s%s", self._jail.name, ip, (', action %r' % list(actions.keys())[0] if len(actions) == 1 else ''))
		# a reban round (e.g. after a ban epoch change) re-confirms the
		# delivery state of every selected action:
		ticket.actionStatus.begin(ActionStatus.BAN, actions.keys())
		for name, action in actions.items():
			try:
				logSys.debug("[%s] action %r: reban %s", self._jail.name, name, ip)
				if not aInfo.immutable: aInfo.reset()
				action.reban(aInfo)
			except Exception as e:
				ticket.actionStatus.mark(ActionStatus.BAN, name, ActionStatus.FAILED, e)
				logSys.error(
					"Failed to execute reban jail '%s' action '%s' "
					"info '%r': %s",
					self._jail.name, name, aInfo, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
				self.__syncActionStates(ticket, ActionStatus.BAN)
				# keep existing semantics: stop this reban round on first failure
				# (the remaining selected actions stay pending and are retried):
				return 0
			else:
				ticket.actionStatus.mark(ActionStatus.BAN, name, ActionStatus.SUCCESS)
		# after all actions are processed set banned flag:
		ticket.banned = True
		if self.banEpoch: # be sure tickets always have the same ban epoch (default 0):
			ticket.banEpoch = self.banEpoch
		self.__syncActionStates(ticket, ActionStatus.BAN)
		return 1

	def __dispatchBan(self, ticket, aInfo, actions=None):
		"""Execute the ban operation of all (or given) actions for a ticket.

		Each action is dispatched independently: a failure of one action is
		recorded in the ticket's :class:`ActionStatus` and logged, but does
		not prevent the remaining actions from being executed (partial
		success stays visible). Returns the list of action names that failed.
		"""
		if actions is None:
			actions = self._actions
		failed = []
		for name, action in actions.items():
			try:
				if ticket.restored and getattr(action, 'norestored', False):
					ticket.actionStatus.mark(ActionStatus.BAN, name, ActionStatus.SKIPPED)
					continue
				if not aInfo.immutable:
					aInfo.reset()
				action.ban(aInfo)
			except Exception as e:
				failed.append(name)
				ticket.actionStatus.mark(ActionStatus.BAN, name, ActionStatus.FAILED, e)
				logSys.error(
					"Failed to execute ban jail '%s' action '%s' "
					"info '%r': %s",
					self._jail.name, name, aInfo, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
			else:
				ticket.actionStatus.mark(ActionStatus.BAN, name, ActionStatus.SUCCESS)
		return failed

	def __syncActionStates(self, ticket, phase):
		"""Persist the current per-action delivery state of a ticket."""
		db = self._jail.database
		if db is None:
			return
		try:
			states = dict((name, rec) for name, rec
				in ticket.actionStatus.to_dict().get(phase, {}).items()
				if name in self._actions)
			if not states:
				return
			db.saveBanActionStates(self._jail, ticket.getID(), states, phase=phase)
		except Exception as e:
			logSys.error(
				"Failed to persist action %s state for jail '%s' ip %s: %s",
				phase, self._jail.name, ticket.getID(), e,
				exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)

	def getActionStatus(self, ip=None):
		"""Return per-action delivery state for one IP or for all tracked tickets.

		Parameters
		----------
		ip : str, IPAddr or None
			If given, return the state dict (see
			:meth:`ActionStatus.to_dict`) of that ticket or ``None`` when
			the IP is not tracked. If ``None``, return an ordered mapping of
			IP string -> state dict for every banned ticket and every ticket
			with pending unban retries.
		"""
		if ip is not None:
			ticket = self._getTrackedTicket(ip)
			return ticket.actionStatus.to_dict() if ticket is not None else None
		result = OrderedDict()
		for ticket in list(self.banManager):
			result[str(ticket.getID())] = ticket.actionStatus.to_dict()
		with self.__actionStatusLock:
			for fid, ticket in self.__pendingUnBan.items():
				result.setdefault(str(fid), ticket.actionStatus.to_dict())
		return result

	def _getTrackedTicket(self, ip):
		"""Find a tracked ticket in the ban manager or the pending-unban registry."""
		ticket = self.banManager.getTicket(ip)
		if ticket is not None:
			return ticket
		with self.__actionStatusLock:
			ticket = self.__pendingUnBan.get(ip)
			if ticket is not None:
				return ticket
			if not isinstance(ip, IPAddr):
				try:
					return self.__pendingUnBan.get(IPAddr(ip))
				except Exception:
					return None
		return None

	def retryFailedActions(self):
		"""Re-dispatch actions whose last ban/unban delivery failed or is pending.

		Only actions with state ``failed`` or ``pending`` are executed again;
		actions already reported ``success`` (or intentionally skipped) are
		never called again, so successful backends do not receive duplicate
		ban/unban commands. The retry covers both ban tickets still in the
		ban manager and tickets detached after a failed unban.

		Returns
		-------
		int
			Number of action dispatches attempted by this sweep.
		"""
		cnt = 0
		cnt += self.__retryBanActions()
		cnt += self.__retryUnBanActions()
		return cnt

	def __checkActionRetry(self):
		"""Throttled :meth:`retryFailedActions` call for the actions main loop."""
		now = MyTime.time()
		if now < self.__lastActionRetryTM + self.actionRetryInterval:
			return
		self.__lastActionRetryTM = now
		try:
			self.retryFailedActions()
		except Exception as e: # pragma: no cover - defensive, loop must survive
			logSys.error("[%s] error during action status retry check: %s",
				self._jail.name, e,
				exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)

	def __retryBanActions(self):
		cnt = 0
		# snapshot tickets - the ban manager may change concurrently:
		for ticket in list(self.banManager):
			try:
				names = [name for name in ticket.actionStatus.todo_actions(ActionStatus.BAN)
					if name in self._actions]
				if not names:
					continue
				aInfo = self._getActionInfo(ticket)
				for name in names:
					action = self._actions[name]
					try:
						if ticket.restored and getattr(action, 'norestored', False):
							ticket.actionStatus.mark(ActionStatus.BAN, name, ActionStatus.SKIPPED)
							continue
						if not aInfo.immutable:
							aInfo.reset()
						logSys.debug("[%s] action %r: retry ban %s",
							self._jail.name, name, ticket.getID())
						action.ban(aInfo)
					except Exception as e:
						ticket.actionStatus.mark(ActionStatus.BAN, name, ActionStatus.FAILED, e)
						logSys.error(
							"Failed to retry ban jail '%s' action '%s' "
							"info '%r': %s",
							self._jail.name, name, aInfo, e,
							exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
					else:
						ticket.actionStatus.mark(ActionStatus.BAN, name, ActionStatus.SUCCESS)
						cnt += 1
				self.__syncActionStates(ticket, ActionStatus.BAN)
			except Exception as e: # pragma: no cover - defensive per ticket
				logSys.error("[%s] retry ban failed for ticket %r: %s",
					self._jail.name, ticket, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
		return cnt

	def __retryUnBanActions(self):
		cnt = 0
		with self.__actionStatusLock:
			pending = list(self.__pendingUnBan.values())
		for ticket in pending:
			try:
				names = [name for name in ticket.actionStatus.todo_actions(ActionStatus.UNBAN)
					if name in self._actions]
				if not names:
					# the failing actions were removed (reload/stop) or are gone:
					with self.__actionStatusLock:
						self.__pendingUnBan.pop(ticket.getID(), None)
					continue
				cnt += len(names)
				actions = OrderedDict((name, self._actions[name]) for name in names)
				# __unBan records the new states and updates the pending registry:
				self.__unBan(ticket, actions=actions, log="Retry Unban")
			except Exception as e: # pragma: no cover - defensive per ticket
				logSys.error("[%s] retry unban failed for ticket %r: %s",
					self._jail.name, ticket, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
		return cnt

	def __trackUnBanResult(self, ticket, failed):
		"""Remember tickets with failed unban actions for later re-dispatch."""
		with self.__actionStatusLock:
			fid = ticket.getID()
			if failed:
				self.__pendingUnBan[fid] = ticket
			else:
				self.__pendingUnBan.pop(fid, None)

	def _prolongBan(self, ticket):
		# prevent to prolong ticket that was removed in-between,
		# if it in ban list - ban time already prolonged (and it stays there):
		if not self.banManager._inBanList(ticket): return
		# do actions :
		aInfo = None
		for name, action in self._actions.items():
			try:
				if ticket.restored and getattr(action, 'norestored', False):
					continue
				if not action._prolongable:
					continue
				if aInfo is None:
					aInfo = self._getActionInfo(ticket)
				if not aInfo.immutable: aInfo.reset()
				action.prolong(aInfo)
			except Exception as e:
				logSys.error(
					"Failed to execute ban jail '%s' action '%s' "
					"info '%r': %s",
					self._jail.name, name, aInfo, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)

	def __checkUnBan(self, maxCount=None):
		"""Check for IP address to unban.

		Unban IP addresses which are outdated.
		"""
		lst = self.banManager.unBanList(MyTime.time(), maxCount)
		for ticket in lst:
			self.__unBan(ticket)
		cnt = len(lst)
		if cnt:
			logSys.debug("Unbanned %s, %s ticket(s) in %r", 
				cnt, self.banManager.size(), self._jail.name)
		return cnt

	def __flushBan(self, db=False, actions=None, stop=False):
		"""Flush the ban list.

		Unban all IP address which are still in the banning list.

		If actions specified, don't flush list - just execute unban for 
		given actions (reload, obsolete resp. removed actions).
		"""
		log = "Unban" if not stop else "Repeal Ban"
		if actions is None:
			logSys.debug("  Flush ban list")
			lst = self.banManager.flushBanList()
		else:
			log = None # don't log "[jail] Unban ..." if removing actions only.
			lst = iter(self.banManager)
		cnt = 0
		# first we'll execute flush for actions supporting this operation:
		unbactions = {}
		for name, action in (actions if actions is not None else self._actions).items():
			try:
				if hasattr(action, 'flush') and (not isinstance(action, CommandAction) or action.actionflush):
					logSys.notice("[%s] Flush ticket(s) with %s", self._jail.name, name)
					if action.flush():
						continue
			except Exception as e:
				logSys.error("Failed to flush bans in jail '%s' action '%s': %s",
					self._jail.name, name, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
				logSys.info("No flush occurred, do consistency check")
				if hasattr(action, 'consistencyCheck'):
					def _beforeRepair():
						if stop and not getattr(action, 'actionrepair_on_unban', None): # don't need repair on stop
							logSys.error("Invariant check failed. Flush is impossible.")
							return False
						return True
					action.consistencyCheck(_beforeRepair)
					continue
			# fallback to single unbans:
			logSys.debug("  Unban tickets each individually")
			unbactions[name] = action
		actions = unbactions
		# flush the database also:
		if db and self._jail.database is not None:
			logSys.debug("  Flush jail in database")
			self._jail.database.delBan(self._jail)
		# unban each ticket with non-flusheable actions:
		for ticket in lst:
			# unban ip:
			self.__unBan(ticket, actions=actions, log=log)
			cnt += 1
		logSys.debug("  Unbanned %s, %s ticket(s) in %r", 
			cnt, self.banManager.size(), self._jail.name)
		return cnt

	def __unBan(self, ticket, actions=None, log="Unban"):
		"""Unbans host corresponding to the ticket.

		Executes the actions in order to unban the host given in the
		ticket.

		Parameters
		----------
		ticket : FailTicket
			Ticket of failures of which to unban
		"""
		if actions is None:
			unbactions = self._actions
		else:
			unbactions = actions
		ip = ticket.getID()
		aInfo = self._getActionInfo(ticket)
		if log:
			logSys.notice("[%s] %s %s", self._jail.name, log, ip)
		failed = []
		for name, action in unbactions.items():
			try:
				logSys.debug("[%s] action %r: unban %s", self._jail.name, name, ip)
				if not aInfo.immutable: aInfo.reset()
				action.unban(aInfo)
			except Exception as e:
				failed.append(name)
				ticket.actionStatus.mark(ActionStatus.UNBAN, name, ActionStatus.FAILED, e)
				logSys.error(
					"Failed to execute unban jail '%s' action '%s' "
					"info '%r': %s",
					self._jail.name, name, aInfo, e,
					exc_info=logSys.getEffectiveLevel()<=logging.DEBUG)
			else:
				ticket.actionStatus.mark(ActionStatus.UNBAN, name, ActionStatus.SUCCESS)
		# failed unbans are kept for the next retry sweep (the ticket may no
		# longer be in the ban manager after expiry/removal):
		self.__trackUnBanResult(ticket, failed)
		return len(failed)

	def status(self, flavor="basic"):
		"""Status of current and total ban counts and current banned IP list.
		"""
		# TODO: Allow this list to be printed as 'status' output
		supported_flavors = ["short", "basic", "stats", "cymru"]
		if flavor is None or flavor not in supported_flavors:
			logSys.warning("Unsupported extended jail status flavor %r. Supported: %s" % (flavor, supported_flavors))
		if flavor == "stats":
			return (self.banManager.size(), self.banManager.getBanTotal())
		# Always print this information (basic)
		if flavor != "short":
			banned = self.banManager.getBanList()
			cnt = len(banned)
		else:
			cnt = self.banManager.size()
		ret = [("Currently banned", cnt),
			   ("Total banned", self.banManager.getBanTotal())]
		if flavor != "short":
			ret += [("Banned IP list", banned)]
		if flavor == "cymru":
			cymru_info = self.banManager.getBanListExtendedCymruInfo()
			ret += \
				[("Banned ASN list", self.banManager.geBanListExtendedASN(cymru_info)),
				 ("Banned Country list", self.banManager.geBanListExtendedCountry(cymru_info)),
				 ("Banned RIR list", self.banManager.geBanListExtendedRIR(cymru_info))]
		return ret
