# emacs: -*- mode: python; coding: utf-8; py-indent-offset: 4; indent-tabs-mode: t -*-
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

"""Time zone support for log line date parsing.

The log lines may either contain an explicit time zone (offset or zone
abbreviation), or be interpreted in a *default* time zone (see jail option
``logtimezone`` and the ``--timezone`` argument of ``fail2ban-regex``).

Beside the historically supported fixed offsets (e. g. ``UTC+0200``) and zone
abbreviations (e. g. ``CEST``), this module adds support for IANA named time
zones (e. g. ``Europe/Berlin``).  In opposite to a fixed offset, the UTC offset
of a named zone depends on the date of the parsed log line (notably it changes
at daylight saving time switches), so ambiguous (repeated) and missing
(non-existent) local times around DST transitions are handled using the
``fold`` attribute of :class:`datetime.datetime`.

The time zone database is provided by :mod:`zoneinfo` (standard library since
Python 3.9); on older Python versions the third-party packages
``backports.zoneinfo`` or :mod:`pytz` are used as fall-back (if available).
"""

import datetime
import re
import time

# try to import a time zone database implementation (newest/preferred first):
try: # pragma: no cover - import switch depends on python version
	from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
	_TZ_IMPL = 'zoneinfo'
except ImportError: # pragma: no cover
	ZoneInfo = None
	ZoneInfoNotFoundError = Exception
	try:
		from backports.zoneinfo import ZoneInfo as _BackportsZoneInfo, \
			ZoneInfoNotFoundError as _BackportsZoneInfoNotFoundError
		ZoneInfo = _BackportsZoneInfo
		ZoneInfoNotFoundError = _BackportsZoneInfoNotFoundError
		_TZ_IMPL = 'backports.zoneinfo'
	except ImportError:
		_TZ_IMPL = None

try:
	import pytz
	# pytz is only needed as fall-back for IANA zones if zoneinfo is missing,
	# but remember its availability for diagnostics:
	_HAS_PYTZ = True
except ImportError: # pragma: no cover
	pytz = None
	_HAS_PYTZ = False


## zone abbreviation, e. g. UTC, GMT, CET, CEST ...
TZ_ABBR_RE = r"[A-Z](?:[A-Z]{2,4})?"
## fixed offset based time zone: optional abbreviation followed by optional offset
FIXED_OFFSET_TZ_RE = re.compile(r"(%s)?([+-][01]\d(?::?\d{2})?)?$" % (TZ_ABBR_RE,))

## IANA named time zones look like "Area/Location", optionally with further
## sub-locations and/or an explicit link (POSIX) name after "<" ... ">":
IANA_TZ_RE = re.compile(
	r"^[A-Za-z][A-Za-z0-9+\-_]*"
	r"(?:/[A-Za-z0-9+\-_]+){1,}(?:\[[^\]]+\])?$"
)

#: Name used to force interpretation in the host local time zone.
LOCAL_TZ = "local"
#: Names accepted as alias for the host local time zone.
LOCAL_TZ_ALIASES = (LOCAL_TZ, "host", "localtime", "/etc/localtime")


def _parseFixedOffset(tz):
	"""Parse abbreviation/offset based time zone specification.

	Returns the offset in minutes or ``None`` if the specification does not
	match the fixed offset syntax (then it may be an IANA named zone).
	"""
	m = FIXED_OFFSET_TZ_RE.match(tz)
	if m is None:
		return None
	abbr, tzo = m.groups()
	# import lazily to avoid circular import (strptime imports this module):
	from .strptime import TZ_ABBR_OFFS
	if abbr not in TZ_ABBR_OFFS:
		return None
	if not tzo: # without offset (abbreviation or aliases like UTC/GMT/Z):
		return TZ_ABBR_OFFS[abbr]
	if len(tzo) <= 3: # short tzo (hh only)
		# [+-]hh --> [+-]hh*60
		return TZ_ABBR_OFFS[abbr] + int(tzo) * 60
	if tzo[3] != ':':
		# [+-]hhmm --> [+-]1 * (hh*60 + mm)
		return TZ_ABBR_OFFS[abbr] + (-1 if tzo[0] == '-' else 1) * (
			int(tzo[1:3]) * 60 + int(tzo[3:5]))
	# [+-]hh:mm --> [+-]1 * (hh*60 + mm)
	return TZ_ABBR_OFFS[abbr] + (-1 if tzo[0] == '-' else 1) * (
		int(tzo[1:3]) * 60 + int(tzo[4:6]))


class TimeZone(object):
	"""Base class / wrapper of a time zone used to interpret log lines.

	Each instance provides :meth:`getOffset` returning the UTC offset (in
	minutes) valid for a given (naive) local :class:`datetime.datetime`.
	"""

	__slots__ = ('_name',)

	def __init__(self, name):
		self._name = name

	@property
	def name(self):
		"""Original symbolic name of the time zone (as supplied by user)."""
		return self._name

	def __str__(self):
		return self._name

	def __repr__(self):
		return "%s(%r)" % (self.__class__.__name__, self._name)

	def __eq__(self, other):
		if isinstance(other, TimeZone):
			return self._name == other._name and type(self) == type(other)
		if isinstance(other, int):
			# historical API stored/returned offsets as integers:
			off = self.getOffset(datetime.datetime.now())
			return off == other
		return NotImplemented

	def __ne__(self, other):
		res = self.__eq__(other)
		if res is NotImplemented:
			return res
		return not res

	def __hash__(self):
		return hash((self.__class__.__name__, self._name))

	def getOffset(self, dt):
		"""Return UTC offset in minutes valid for the naive datetime ``dt``."""
		raise NotImplementedError

	def getDelta(self, dt):
		"""Return UTC offset as :class:`datetime.timedelta` for ``dt``."""
		return datetime.timedelta(minutes=self.getOffset(dt))

	def localize(self, dt):
		"""Attach this time zone to a naive local datetime ``dt``.

		Returns an aware datetime; the caller must not rely on any particular
		aware-datetime implementation (``zoneinfo`` vs. ``pytz``), it should
		only use :meth:`datetime.datetime.utctimetuple` / ``utcoffset``.
		"""
		raise NotImplementedError


class FixedOffsetTimeZone(TimeZone):
	"""A time zone with a constant UTC offset (also covers abbreviations)."""

	__slots__ = ('_offset',)

	def __init__(self, name, offset):
		super(FixedOffsetTimeZone, self).__init__(name)
		self._offset = int(offset)

	@property
	def offset(self):
		return self._offset

	def getOffset(self, dt):
		return self._offset

	def localize(self, dt):
		return dt.replace(tzinfo=datetime.timezone(self.getDelta(dt), self._name))


class LocalTimeZone(TimeZone):
	"""The host local time zone.

	The offset is computed per date from the C library (``time.mktime``),
	so the daylight saving time rules of the host are respected.  The host
	time zone may change at runtime (``TZ`` environment / ``time.tzset``),
	therefore nothing is cached here.
	"""

	__slots__ = ()

	def __init__(self, name=LOCAL_TZ):
		super(LocalTimeZone, self).__init__(name)

	def getOffset(self, dt):
		# datetime.timestamp() interprets the naive datetime in local time and
		# honors PEP 495 fold (unlike time.mktime(dt.timetuple())); compare it
		# with the UTC interpretation to derive the local offset in minutes:
		import calendar
		return int(round((calendar.timegm(dt.utctimetuple()) -
			dt.timestamp()) / 60.0))

	def localize(self, dt):
		return dt.replace(tzinfo=datetime.timezone(self.getDelta(dt),
			time.tzname[0] if time.tzname else self._name))


class IANATimeZone(TimeZone):
	"""An IANA named time zone (e. g. ``Europe/Berlin``) including DST rules.

	The UTC offset is computed individually for every log line date, thus
	repeated (ambiguous) and non-existent local times around DST transitions
	are handled deterministically using ``datetime.fold``.
	"""

	__slots__ = ('_tz',)

	def __init__(self, name, tz):
		super(IANATimeZone, self).__init__(name)
		self._tz = tz

	def getOffset(self, dt):
		aware = self.localize(dt)
		# round() rather than int(... // 60): some tz database entries (e. g.
		# historical LMT) carry sub-minute offsets which must not be truncated:
		return int(round(aware.utcoffset().total_seconds() / 60))

	def localize(self, dt):
		tz = self._tz
		if ZoneInfo is not None and isinstance(tz, ZoneInfo):
			# zoneinfo (and backports.zoneinfo) understand fold natively;
			# replace(tzinfo=...) is the PEP 495 compliant construction:
			return dt.replace(tzinfo=tz)
		# pytz fall-back: mirror PEP 495 fold semantics - fold=0 selects the
		# first (DST) occurrence, fold=1 the second (standard) occurrence;
		# the same is_dst flag resolves non-existent (gap) times:
		return tz.localize(dt, is_dst=not bool(dt.fold))


class _TZCache(dict):
	"""Small cache avoiding repeated lookups of named time zones."""

	def __missing__(self, name):
		tz = self._create(name)
		self[name] = tz
		return tz

	@staticmethod
	def _create(name):
		# host local time zone:
		if name in LOCAL_TZ_ALIASES:
			return LocalTimeZone(name)
		# fixed offset / abbreviation based time zone:
		offset = _parseFixedOffset(name)
		if offset is not None:
			return FixedOffsetTimeZone(name, offset)
		# IANA named time zone:
		if not IANA_TZ_RE.match(name):
			raise ValueError("Unknown or unsupported time zone: %r" % name)
		if ZoneInfo is not None:
			try:
				return IANATimeZone(name, ZoneInfo(name))
			except ZoneInfoNotFoundError:
				raise ValueError("Unknown or unsupported time zone: %r" % name)
		if _HAS_PYTZ:
			try:
				return IANATimeZone(name, pytz.timezone(name))
			except pytz.UnknownTimeZoneError:
				raise ValueError("Unknown or unsupported time zone: %r" % name)
		raise ValueError(
			"Named time zone %r cannot be loaded: neither zoneinfo nor pytz "
			"is available (install tzdata / backports.zoneinfo or pytz)" % name)


_tzCache = _TZCache()


def getTimeZone(tz):
	"""Return a cached :class:`TimeZone` wrapper for symbolic ``tz``.

	``tz`` may be ``None`` (returns ``None``), an integer offset (minutes, as
	produced by the historical API), or a symbolic name (fixed offset, zone
	abbreviation, IANA name or :data:`LOCAL_TZ`).
	"""
	if tz is None:
		return None
	if isinstance(tz, TimeZone):
		return tz
	if isinstance(tz, int):
		sign = '-' if tz < 0 else '+'
		hh, mm = divmod(abs(tz), 60)
		return FixedOffsetTimeZone("UTC%s%02d%02d" % (sign, hh, mm), tz)
	if not isinstance(tz, str):
		raise ValueError("Unknown or unsupported time zone: %r" % (tz,))
	tz = tz.strip()
	if not tz:
		return None
	return _tzCache[tz]


def validateTimeZone(tz):
	"""Validate a time zone specification.

	Returns the corresponding :class:`TimeZone` object (or ``None``); raises
	:class:`ValueError` for unknown/unsupported values.  Historically this
	returned an integer offset in minutes for fixed offset zones - callers
	should use :meth:`TimeZone.getOffset` instead of relying on the type.
	"""
	if tz is None:
		return None
	tzobj = getTimeZone(tz)
	if tzobj is None:
		raise ValueError("Unknown or unsupported time zone: %r" % (tz,))
	return tzobj


def getLocalTimeZone():
	"""Return the cached :class:`LocalTimeZone` singleton."""
	return getTimeZone(LOCAL_TZ)
