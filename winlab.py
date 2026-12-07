"""winlab: the lab bench for Hands-On IIS Hosting and Active Directory Permissions.

Every function in this file is built by hand, and explained, in one of the labs
first; the lab is named in each docstring. From then on, later labs import it
from here instead of redefining it. That is the same rule the series follows
throughout: build it by hand once, check it against Windows, then reuse it.

Nothing in here needs administrator rights, IIS, or an Active Directory domain.
The ctypes helpers need Windows; the pure-Python parts run anywhere.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import platform
import re
import struct
import subprocess
from dataclasses import dataclass, field

IS_WINDOWS = platform.system() == 'Windows'

# ---------------------------------------------------------------------------
# Talking to Windows (Labs 01-03)
# ---------------------------------------------------------------------------

def ps(command: str, check: bool = True) -> str:
    """Run a command in Windows PowerShell and return what it printed (Lab 03).

    The script travels as -EncodedCommand (base64 of UTF-16LE), so no command-line
    parser (Windows', cmd.exe's or PowerShell's own) ever gets a chance to reinterpret
    it, and the output is forced to UTF-8 so non-ASCII text survives the trip back.
    """
    script = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8\n"
              "$ProgressPreference = 'SilentlyContinue'\n" + command)
    encoded = base64.b64encode(script.encode('utf-16-le')).decode('ascii')
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
        capture_output=True, text=True, encoding='utf-8', errors='replace')
    if check and result.returncode != 0:
        raise RuntimeError(_clean_ps_error(result.stderr) or f'PowerShell exited with {result.returncode}')
    return result.stdout.rstrip()


def _clean_ps_error(stderr: str) -> str:
    """PowerShell writes errors to stderr as CLIXML when its output is redirected; pull out the text."""
    if '#< CLIXML' not in stderr:
        return stderr.strip()
    lines = re.findall(r'<S S="Error">(.*?)</S>', stderr)
    text = ''.join(lines).replace('_x000D_', '').replace('_x000A_', '\n')
    return text.strip()


def ps_json(command: str):
    """Run PowerShell, return its objects as Python data: always a list (Lab 03)."""
    out = ps(f'ConvertTo-Json -Depth 6 -Compress -InputObject @({command})')
    return json.loads(out) if out else []


def run(*args: str) -> subprocess.CompletedProcess:
    """Run a native Windows program (icacls, whoami, sc, netsh...) and capture its output (Lab 01).

    Console programs write in the OEM code page when their output is piped, hence encoding='oem'.
    """
    return subprocess.run(list(args), capture_output=True, text=True,
                          encoding='oem' if IS_WINDOWS else 'utf-8', errors='replace')


_EMAIL = re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+')


def redact(text: str) -> str:
    """Mask e-mail addresses, e.g. a Microsoft account sign-in name, before printing (Lab 05)."""
    return _EMAIL.sub('<email redacted>', text)


# ---------------------------------------------------------------------------
# Security identifiers (Lab 04)
# ---------------------------------------------------------------------------

def sid_to_bytes(sid: str) -> bytes:
    """String SID -> the binary form Windows stores in tokens, ACLs and AD (Lab 04)."""
    parts = sid.split('-')
    if len(parts) < 3 or parts[0].upper() != 'S':
        raise ValueError(f'not a SID: {sid!r}')
    revision, authority = int(parts[1]), int(parts[2], 0)
    subs = [int(p) for p in parts[3:]]
    return (struct.pack('<BB', revision, len(subs)) + authority.to_bytes(6, 'big')
            + struct.pack(f'<{len(subs)}I', *subs))


def sid_from_bytes(data: bytes) -> str:
    """Binary SID -> 'S-1-5-...' (Lab 04)."""
    revision, count = data[0], data[1]
    authority = int.from_bytes(data[2:8], 'big')
    subs = struct.unpack_from(f'<{count}I', data, 8)
    auth = str(authority) if authority < 2 ** 32 else hex(authority)
    return f'S-{revision}-{auth}' + ''.join(f'-{s}' for s in subs)


def virtual_account_sid(prefix_rid: int, name: str, case: str) -> str:
    """S-1-5-<prefix_rid>- followed by the SHA-1 of the name, read as five 32-bit numbers (Lab 04).

    Service SIDs (S-1-5-80) hash the upper-cased name; IIS application pool
    SIDs (S-1-5-82) hash the lower-cased name. Lab 04 measures both.
    """
    text = name.upper() if case == 'upper' else name.lower()
    digest = hashlib.sha1(text.encode('utf-16-le')).digest()
    return f'S-1-5-{prefix_rid}-' + '-'.join(str(x) for x in struct.unpack('<5I', digest))


def service_sid(service_name: str) -> str:
    """The SID of 'NT SERVICE\\<name>', as `sc showsid` prints it (Lab 04)."""
    return virtual_account_sid(80, service_name, 'upper')


def app_pool_sid(pool_name: str) -> str:
    """The SID of 'IIS AppPool\\<name>', the identity behind ApplicationPoolIdentity (Lab 04)."""
    return virtual_account_sid(82, pool_name, 'lower')


# Two-letter SID aliases used in SDDL (Lab 06). Domain-relative ones (DA, DU...) need a domain SID.
SDDL_SIDS = {
    'WD': 'S-1-1-0', 'CO': 'S-1-3-0', 'CG': 'S-1-3-1', 'OW': 'S-1-3-4',
    'NU': 'S-1-5-2', 'IU': 'S-1-5-4', 'SU': 'S-1-5-6', 'AN': 'S-1-5-7',
    'PS': 'S-1-5-10', 'AU': 'S-1-5-11', 'RC': 'S-1-5-12', 'SY': 'S-1-5-18',
    'LS': 'S-1-5-19', 'NS': 'S-1-5-20', 'WR': 'S-1-5-33',
    'BA': 'S-1-5-32-544', 'BU': 'S-1-5-32-545', 'BG': 'S-1-5-32-546',
    'PU': 'S-1-5-32-547', 'AO': 'S-1-5-32-548', 'SO': 'S-1-5-32-549',
    'PO': 'S-1-5-32-550', 'BO': 'S-1-5-32-551', 'RE': 'S-1-5-32-552',
    'RU': 'S-1-5-32-554', 'RD': 'S-1-5-32-555', 'NO': 'S-1-5-32-556',
    'IS': 'S-1-5-32-568', 'ER': 'S-1-5-32-573', 'AC': 'S-1-15-2-1',
}
SDDL_DOMAIN_RIDS = {'LA': 500, 'LG': 501, 'DA': 512, 'DU': 513, 'DG': 514, 'DC': 515,
                    'DD': 516, 'CA': 517, 'SA': 518, 'EA': 519, 'PA': 520}

WELL_KNOWN_NAMES = {
    'S-1-1-0': 'Everyone', 'S-1-3-0': 'CREATOR OWNER', 'S-1-3-1': 'CREATOR GROUP',
    'S-1-3-4': 'OWNER RIGHTS', 'S-1-5-2': 'NETWORK', 'S-1-5-4': 'INTERACTIVE',
    'S-1-5-6': 'SERVICE', 'S-1-5-7': 'ANONYMOUS LOGON', 'S-1-5-10': 'SELF',
    'S-1-5-11': 'Authenticated Users', 'S-1-5-15': 'This Organization',
    'S-1-5-17': 'IUSR', 'S-1-5-18': 'SYSTEM', 'S-1-5-19': 'LOCAL SERVICE',
    'S-1-5-20': 'NETWORK SERVICE', 'S-1-5-32-544': 'Administrators',
    'S-1-5-32-545': 'Users', 'S-1-5-32-546': 'Guests', 'S-1-5-32-568': 'IIS_IUSRS',
}


def friendly(sid: str, names: dict | None = None) -> str:
    """A readable label for a SID: a name from `names`, a well-known name, or the SID itself."""
    if names and sid in names:
        return names[sid]
    return WELL_KNOWN_NAMES.get(sid, sid)


# ---------------------------------------------------------------------------
# Access masks (Lab 06)
# ---------------------------------------------------------------------------

GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL = 0x80000000, 0x40000000, 0x20000000, 0x10000000
MAXIMUM_ALLOWED, ACCESS_SYSTEM_SECURITY = 0x02000000, 0x01000000
DELETE, READ_CONTROL, WRITE_DAC, WRITE_OWNER, SYNCHRONIZE = 0x10000, 0x20000, 0x40000, 0x80000, 0x100000

FILE_RIGHTS = {  # bit -> name, for files and folders
    0x1: 'ReadData/ListDirectory', 0x2: 'WriteData/AddFile', 0x4: 'AppendData/AddSubdirectory',
    0x8: 'ReadExtendedAttributes', 0x10: 'WriteExtendedAttributes', 0x20: 'Execute/Traverse',
    0x40: 'DeleteSubdirectoriesAndFiles', 0x80: 'ReadAttributes', 0x100: 'WriteAttributes',
    DELETE: 'Delete', READ_CONTROL: 'ReadPermissions', WRITE_DAC: 'ChangePermissions',
    WRITE_OWNER: 'TakeOwnership', SYNCHRONIZE: 'Synchronize',
    ACCESS_SYSTEM_SECURITY: 'AccessSystemSecurity', MAXIMUM_ALLOWED: 'MaximumAllowed',
    GENERIC_ALL: 'GenericAll', GENERIC_EXECUTE: 'GenericExecute',
    GENERIC_WRITE: 'GenericWrite', GENERIC_READ: 'GenericRead',
}

DS_RIGHTS = {  # bit -> name, for Active Directory objects (Lab 16): same bits, different meanings
    0x1: 'CreateChild', 0x2: 'DeleteChild', 0x4: 'ListChildren', 0x8: 'Self (validated write)',
    0x10: 'ReadProperty', 0x20: 'WriteProperty', 0x40: 'DeleteTree', 0x80: 'ListObject',
    0x100: 'ControlAccess (extended right)',
    DELETE: 'Delete', READ_CONTROL: 'ReadPermissions', WRITE_DAC: 'ModifyPermissions',
    WRITE_OWNER: 'ModifyOwner', GENERIC_ALL: 'GenericAll', GENERIC_EXECUTE: 'GenericExecute',
    GENERIC_WRITE: 'GenericWrite', GENERIC_READ: 'GenericRead',
}

# GenericRead, GenericWrite, GenericExecute, GenericAll -> specific rights, per object type
GENERIC_MAPPINGS = {
    'file': (0x120089, 0x120116, 0x1200A0, 0x1F01FF),
    'ds': (0x20094, 0x20028, 0x20004, 0xF01FF),
}

# The named file permissions, as icacls abbreviates them (largest first, so the best match wins)
ICACLS_NAMES = [('F', 0x1F01FF), ('M', 0x1301BF), ('RX', 0x1200A9), ('R', 0x120089),
                ('W', 0x100116), ('D', 0x10000)]
ICACLS_SPECIFIC = [('RD', 0x1), ('WD', 0x2), ('AD', 0x4), ('REA', 0x8), ('WEA', 0x10), ('X', 0x20),
                   ('DC', 0x40), ('RA', 0x80), ('WA', 0x100), ('DE', 0x10000), ('RC', 0x20000),
                   ('WDAC', 0x40000), ('WO', 0x80000), ('S', 0x100000)]


def decode_mask(mask: int, table: dict = FILE_RIGHTS) -> list[str]:
    """Split an access mask into the names of its bits (Lab 06)."""
    names = [name for bit, name in sorted(table.items()) if mask & bit]
    unknown = mask & ~sum(table)
    if unknown:
        names.append(hex(unknown))
    return names


def map_generic(mask: int, mapping: str = 'file') -> int:
    """Replace generic bits with the specific rights they stand for (Lab 06)."""
    read, write, execute, all_ = GENERIC_MAPPINGS[mapping]
    out = mask & ~(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL)
    if mask & GENERIC_READ:
        out |= read
    if mask & GENERIC_WRITE:
        out |= write
    if mask & GENERIC_EXECUTE:
        out |= execute
    if mask & GENERIC_ALL:
        out |= all_
    return out


def short_rights(mask: int) -> str:
    """icacls-style short name for a file access mask: F, M, RX, R, W, or the hex value (Lab 07)."""
    for name, value in ICACLS_NAMES:
        if mask == value:
            return name
    parts, rest = [], mask & ~SYNCHRONIZE
    for name, value in ICACLS_NAMES:
        value &= ~SYNCHRONIZE
        if rest & value == value:
            parts.append(name)
            rest &= ~value
    for name, value in ICACLS_SPECIFIC:                  # what is left, one right at a time
        if rest & value and value != SYNCHRONIZE:
            parts.append(name)
            rest &= ~value
    return ','.join(parts + ([hex(rest)] if rest else [])) or '-'


# ---------------------------------------------------------------------------
# SDDL and security descriptors (Lab 06)
# ---------------------------------------------------------------------------

OI, CI, NP, IO, ID = 0x1, 0x2, 0x4, 0x8, 0x10          # ACE inheritance flags
ACE_FLAGS = {'OI': OI, 'CI': CI, 'NP': NP, 'IO': IO, 'ID': ID, 'SA': 0x40, 'FA': 0x80}

SDDL_RIGHTS = {
    'GA': GENERIC_ALL, 'GR': GENERIC_READ, 'GW': GENERIC_WRITE, 'GX': GENERIC_EXECUTE,
    'RC': READ_CONTROL, 'SD': DELETE, 'WD': WRITE_DAC, 'WO': WRITE_OWNER,
    'CC': 0x1, 'DC': 0x2, 'LC': 0x4, 'SW': 0x8, 'RP': 0x10, 'WP': 0x20,
    'DT': 0x40, 'LO': 0x80, 'CR': 0x100,
    'FA': 0x1F01FF, 'FR': 0x120089, 'FW': 0x120116, 'FX': 0x1200A0,
    'KA': 0xF003F, 'KR': 0x20019, 'KW': 0x20006, 'KX': 0x20019,
}


@dataclass
class Ace:
    """One access control entry (Lab 06). Object ACEs (OA/OD) also carry GUIDs (Lab 16)."""
    type: str                       # 'A' allow, 'D' deny, 'OA'/'OD' object allow/deny, 'AU' audit...
    flags: int
    mask: int
    sid: str
    object_type: str | None = None
    inherited_object_type: str | None = None

    @property
    def is_allow(self) -> bool:
        return self.type in ('A', 'OA')

    @property
    def is_deny(self) -> bool:
        return self.type in ('D', 'OD')

    def sddl(self, names: dict | None = None) -> str:
        flags = ''.join(k for k, v in ACE_FLAGS.items() if self.flags & v)
        rights = next((k for k in ('FA', 'FR', 'FW', 'FX') if SDDL_RIGHTS[k] == self.mask), None)
        rights = rights or f'0x{self.mask:x}'
        sid = next((k for k, v in SDDL_SIDS.items() if v == self.sid), self.sid)
        return f'({self.type};{flags};{rights};{self.object_type or ""};{self.inherited_object_type or ""};{sid})'

    def describe(self, names: dict | None = None, table: dict = FILE_RIGHTS) -> str:
        kind = 'ALLOW' if self.is_allow else 'DENY ' if self.is_deny else self.type
        flags = ''.join(f'({k})' for k, v in ACE_FLAGS.items() if self.flags & v)
        return f'{kind} {friendly(self.sid, names):<28} {short_rights(self.mask):<8} {flags}'


@dataclass
class SecurityDescriptor:
    """Owner, group, and the two ACLs (Lab 06). dacl=None is a NULL DACL: no restrictions at all."""
    owner: str | None = None
    group: str | None = None
    dacl: list[Ace] | None = None
    dacl_flags: str = ''
    sacl: list[Ace] | None = None
    sacl_flags: str = ''

    def sddl(self) -> str:
        alias = lambda s: next((k for k, v in SDDL_SIDS.items() if v == s), s)
        out = ''
        if self.owner:
            out += f'O:{alias(self.owner)}'
        if self.group:
            out += f'G:{alias(self.group)}'
        out += 'D:NO_ACCESS_CONTROL' if self.dacl is None else 'D:' + self.dacl_flags + ''.join(a.sddl() for a in self.dacl)
        return out


def _resolve_sid(token: str, domain_sid: str | None) -> str:
    token = token.strip()
    if token.upper().startswith('S-'):
        return token.upper()
    if token in SDDL_SIDS:
        return SDDL_SIDS[token]
    if token in SDDL_DOMAIN_RIDS and domain_sid:
        return f'{domain_sid}-{SDDL_DOMAIN_RIDS[token]}'
    return token                      # unknown alias: keep it visible rather than guess


def _parse_rights(text: str) -> int:
    text = text.strip()
    if not text:
        return 0
    if text[0].isdigit():
        return int(text, 0)
    mask = 0
    for i in range(0, len(text), 2):
        mask |= SDDL_RIGHTS[text[i:i + 2]]
    return mask


def _parse_flags(text: str) -> int:
    flags = 0
    for i in range(0, len(text), 2):
        flags |= ACE_FLAGS[text[i:i + 2]]
    return flags


def parse_ace(text: str, domain_sid: str | None = None) -> Ace:
    """'(A;OICI;FA;;;SY)' -> Ace (Lab 06)."""
    fields = text.strip('()').split(';')
    ace_type, flags, rights, obj, inh_obj, sid = fields[:6]
    return Ace(ace_type, _parse_flags(flags), _parse_rights(rights), _resolve_sid(sid, domain_sid),
               obj.lower() or None, inh_obj.lower() or None)


def _parse_acl(text: str, domain_sid: str | None):
    if text.startswith('NO_ACCESS_CONTROL'):
        return None, ''
    flags = text[:text.index('(')] if '(' in text else text
    aces = [parse_ace(m, domain_sid) for m in re.findall(r'\([^)]*\)', text)]
    return aces, flags


def parse_sddl(sddl: str, domain_sid: str | None = None) -> SecurityDescriptor:
    """Parse a security descriptor string by hand (Lab 06)."""
    parts = dict(re.findall(r'([OGDS]):(.*?)(?=[OGDS]:(?![^(]*\))|$)', sddl.strip()))
    sd = SecurityDescriptor()
    if 'O' in parts:
        sd.owner = _resolve_sid(parts['O'], domain_sid)
    if 'G' in parts:
        sd.group = _resolve_sid(parts['G'], domain_sid)
    if 'D' in parts:
        sd.dacl, sd.dacl_flags = _parse_acl(parts['D'], domain_sid)
    else:
        sd.dacl = None                # no DACL at all behaves exactly like a NULL DACL
    if 'S' in parts:
        sd.sacl, sd.sacl_flags = _parse_acl(parts['S'], domain_sid)
    return sd


# ---------------------------------------------------------------------------
# Tokens and the access check (Labs 05-06)
# ---------------------------------------------------------------------------

@dataclass
class Token:
    """The parts of an access token that the access check reads (Lab 05)."""
    user: str
    groups: list[str] = field(default_factory=list)       # enabled groups
    deny_only: list[str] = field(default_factory=list)    # match deny ACEs only (UAC, restricted tokens)
    name: str = ''

    def enabled_sids(self) -> set[str]:
        return {self.user, *self.groups}

    def all_sids(self) -> set[str]:
        return self.enabled_sids() | set(self.deny_only)


# The groups a worker process token typically carries; whoami /groups inside an application shows the exact set.
WORKER_GROUPS = ['S-1-1-0', 'S-1-5-11', 'S-1-5-6', 'S-1-5-32-545', 'S-1-5-32-568']   # Everyone, Authenticated
                                                                                    # Users, SERVICE, Users, IIS_IUSRS


def pool_token(pool_name: str) -> Token:
    """A model of the token of a worker process running as ApplicationPoolIdentity (Lab 11)."""
    return Token(app_pool_sid(pool_name), list(WORKER_GROUPS), name=f'IIS AppPool\\{pool_name}')


OWNER_RIGHTS = 'S-1-3-4'


def access_check(sd: SecurityDescriptor, token: Token, desired: int,
                 mapping: str = 'file') -> tuple[bool, int]:
    """Decide whether `token` gets `desired` access to an object protected by `sd` (Lab 06).

    Returns (allowed, granted_mask), like the Win32 AccessCheck function.
    Walks the DACL in order; a deny ACE only matters for rights not already granted.
    """
    desired = map_generic(desired, mapping)
    want_max = bool(desired & MAXIMUM_ALLOWED)
    desired &= ~MAXIMUM_ALLOWED

    if sd.dacl is None:                                   # NULL DACL: everything is allowed
        granted = GENERIC_MAPPINGS[mapping][3] if want_max else desired
        return True, granted | desired

    is_owner = sd.owner in token.enabled_sids()
    owner_rights_ace = any(a.sid == OWNER_RIGHTS and not a.flags & IO for a in sd.dacl)

    granted, denied, remaining = 0, 0, desired
    if is_owner and not owner_rights_ace:                 # implicit owner rights
        granted = READ_CONTROL | WRITE_DAC
        remaining &= ~granted

    for ace in sd.dacl:
        if ace.flags & IO or ace.type not in ('A', 'D'):
            continue                                      # inherit-only ACEs do not apply here
        if ace.sid == OWNER_RIGHTS:
            applies = is_owner
        elif ace.is_deny:
            applies = ace.sid in token.all_sids()         # deny-only groups still match deny ACEs
        else:
            applies = ace.sid in token.enabled_sids()
        if not applies:
            continue
        if want_max:
            if ace.is_deny:
                denied |= ace.mask & ~granted
            else:
                granted |= ace.mask & ~denied
            continue
        if ace.is_deny:
            if ace.mask & remaining:
                return False, 0
        else:
            granted |= ace.mask & desired
            remaining &= ~ace.mask
            if not remaining:
                return True, desired

    if want_max:
        if desired & ~granted or not granted:
            return False, 0
        return True, granted
    return (True, desired) if not remaining else (False, 0)


# ---------------------------------------------------------------------------
# Inheritance (Lab 07)
# ---------------------------------------------------------------------------

CREATOR_OWNER, CREATOR_GROUP = 'S-1-3-0', 'S-1-3-1'


def inherit(parent_dacl: list[Ace], is_container: bool, owner: str, group: str | None = None,
            mapping: str = 'file') -> list[Ace]:
    """The inherited ACEs a new child object receives from its parent's DACL (Lab 07).

    Matches what NTFS writes, including its clean-up. An inherited ACE has two
    jobs: to apply here (unless IO) and to flow further down (if OI/CI). A job an
    earlier ACE of the same type already does for the same trustee, with at least
    the same rights, is dropped; an ACE left with no job is dropped entirely.
    """
    out = []

    def covered(ace: Ace, inheritable: bool) -> bool:
        for e in out:
            if e.type != ace.type or e.sid != ace.sid or ace.mask & ~e.mask:
                continue
            if not inheritable and not e.flags & IO:
                return True
            if inheritable and e.flags & (OI | CI) and not ace.flags & (OI | CI) & ~e.flags:
                return True
        return False

    def add(ace: Ace) -> None:
        applies_here = not ace.flags & IO
        flows_down = bool(ace.flags & (OI | CI))
        if applies_here and covered(ace, inheritable=False):
            applies_here = False
        if flows_down and covered(ace, inheritable=True):
            flows_down = False
        if not applies_here and not flows_down:
            return
        flags = ace.flags if flows_down else ace.flags & ~(OI | CI | IO)
        if not applies_here:
            flags |= IO
        out.append(Ace(ace.type, flags, ace.mask, ace.sid))

    for ace in parent_dacl:
        f = ace.flags
        if is_container:
            if f & CI:
                if f & NP:                                       # stop here: effective on this child only
                    add(_effective(ace, owner, group, mapping))
                elif ace.sid in (CREATOR_OWNER, CREATOR_GROUP) or ace.mask & 0xF0000000:
                    add(_effective(ace, owner, group, mapping))           # applies to the child...
                    add(Ace(ace.type, (f & (OI | CI)) | IO | ID, ace.mask, ace.sid))  # ...and keeps flowing
                else:
                    add(Ace(ace.type, (f & (OI | CI)) | ID, ace.mask, ace.sid))
            elif f & OI and not f & NP:                         # files-only ACE passes through folders
                add(Ace(ace.type, OI | IO | ID, ace.mask, ace.sid))
        elif f & OI:
            add(_effective(ace, owner, group, mapping))
    return out


def _effective(ace: Ace, owner: str, group: str | None, mapping: str) -> Ace:
    sid = {CREATOR_OWNER: owner, CREATOR_GROUP: group or ace.sid}.get(ace.sid, ace.sid)
    return Ace(ace.type, ID, map_generic(ace.mask, mapping), sid)


# ---------------------------------------------------------------------------
# Object-type access checks for directory objects (Lab 16)
# ---------------------------------------------------------------------------

def access_check_by_type(sd: SecurityDescriptor, token: Token, desired: int,
                         tree: list[tuple[int, str]]) -> list[bool]:
    """Per-node answers for an object-type tree, like AccessCheckByTypeResultList (Lab 16).

    tree is [(level, guid), ...] in order: level 0 the object's class, then
    property sets / extended rights, then properties. Rules, measured in Lab 16:
      - an ACE with no object type applies to every node; one with a GUID applies
        to that node and everything below it;
      - an allow grants rights to its nodes, and a parent counts as granted once
        all of its children are;
      - a deny hits each node that still lacks a denied right, and also fails
        every ancestor of such a node - but not its other descendants.
    """
    n = len(tree)
    parent, stack = [], []
    for i, (level, _) in enumerate(tree):
        while stack and tree[stack[-1]][0] >= level:
            stack.pop()
        parent.append(stack[-1] if stack else None)
        stack.append(i)
    children = {i: [j for j in range(n) if parent[j] == i] for i in range(n)}

    def subtree(i):
        out = [i]
        for c in children[i]:
            out += subtree(c)
        return out

    def ancestors(i):
        out, p = [], parent[i]
        while p is not None:
            out.append(p)
            p = parent[p]
        return out

    desired = map_generic(desired, 'ds')
    if sd.dacl is None:
        return [True] * n
    remaining, denied = [desired] * n, [False] * n
    is_owner = sd.owner in token.enabled_sids()
    if is_owner and not any(a.sid == OWNER_RIGHTS and not a.flags & IO for a in sd.dacl):
        remaining = [r & ~(READ_CONTROL | WRITE_DAC) for r in remaining]

    for ace in sd.dacl:
        if ace.flags & IO or ace.type not in ('A', 'D', 'OA', 'OD'):
            continue
        if ace.sid == OWNER_RIGHTS:
            applies = is_owner
        else:
            applies = ace.sid in (token.all_sids() if ace.is_deny else token.enabled_sids())
        if not applies:
            continue
        if ace.object_type:
            matches = [i for i, (_, guid) in enumerate(tree) if guid == ace.object_type]
            if not matches:
                continue                     # about a property this request does not touch
            root = matches[0]
        else:
            root = 0
        if ace.is_allow:
            for t in subtree(root):
                remaining[t] &= ~ace.mask
            for a in ancestors(root):        # a parent is granted what all its children are
                union = 0
                for c in children[a]:
                    union |= remaining[c]
                remaining[a] &= union
        else:
            for t in [t for t in subtree(root) if remaining[t] & ace.mask]:
                for u in [t] + ancestors(t):
                    denied[u] = True
    return [not denied[i] and remaining[i] == 0 for i in range(n)]


# schemaIDGUIDs (classes, attributes, property sets) and rightsGuids (extended rights, validated writes)
# from the Active Directory schema documentation (Labs 16-19)
SCHEMA_GUIDS = {
    'user': 'bf967aba-0de6-11d0-a285-00aa003049e2',                      # classes
    'group': 'bf967a9c-0de6-11d0-a285-00aa003049e2',
    'computer': 'bf967a86-0de6-11d0-a285-00aa003049e2',
    'organizationalUnit': 'bf967aa5-0de6-11d0-a285-00aa003049e2',
    'domainDNS': '19195a5b-6da0-11d0-afd3-00c04fd930c9',
    'Personal-Information': '77b5b886-944a-11d1-aebd-0000f80367c1',      # property sets
    'User-Account-Restrictions': '4c164200-20c0-11d0-a768-00aa006e0529',
    'telephoneNumber': 'bf967a49-0de6-11d0-a285-00aa003049e2',           # attributes
    'pwdLastSet': 'bf967a0a-0de6-11d0-a285-00aa003049e2',
    'lockoutTime': '28630ebf-41d5-11d1-a9c1-0000f80367c1',
    'member': 'bf9679c0-0de6-11d0-a285-00aa003049e2',                    # also the Self-Membership validated write
    'servicePrincipalName': 'f3a64788-5306-11d1-a9c5-0000f80367c1',      # also the Validated-SPN validated write
    'msDS-AllowedToActOnBehalfOfOtherIdentity': '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79',
    'User-Force-Change-Password': '00299570-246d-11d0-a768-00aa006e0529',  # extended rights ("Reset Password")
    'User-Change-Password': 'ab721a53-1e2f-11d0-9819-00aa0040529b',
    'DS-Replication-Get-Changes': '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2',
    'DS-Replication-Get-Changes-All': '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2',
}
PROPERTY_SET_OF = {'telephoneNumber': 'Personal-Information', 'pwdLastSet': 'User-Account-Restrictions'}
PRINCIPAL_SELF = 'S-1-5-10'


def ds_inherited(parent_dacl: list[Ace], child_class: str) -> list[Ace]:
    """The ACEs a new directory object of class child_class (a schema GUID) inherits (Lab 16).

    Only container-inherit (CI) ACEs flow. One with an inherited object type applies
    only to children of that class; for others it is copied inherit-only (IO), to
    keep flowing to their own children unless NP stops it.
    """
    out = []
    for ace in parent_dacl:
        if not ace.flags & CI:
            continue
        applies = ace.inherited_object_type in (None, child_class)
        flows = not ace.flags & NP
        if not applies and not flows:
            continue
        flags = ID | (CI if flows else 0) | (0 if applies else IO)
        out.append(Ace(ace.type, flags, ace.mask, ace.sid, ace.object_type, ace.inherited_object_type))
    return out


# ---------------------------------------------------------------------------
# Windows APIs through ctypes (Labs 04-07, 16)
# ---------------------------------------------------------------------------

if IS_WINDOWS:
    import ctypes.wintypes as wt

    _advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    _kernel = ctypes.WinDLL('kernel32', use_last_error=True)

    class GENERIC_MAPPING(ctypes.Structure):
        _fields_ = [('GenericRead', wt.DWORD), ('GenericWrite', wt.DWORD),
                    ('GenericExecute', wt.DWORD), ('GenericAll', wt.DWORD)]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [('Sid', ctypes.c_void_p), ('Attributes', wt.DWORD)]

    class GUID(ctypes.Structure):
        _fields_ = [('Data1', wt.DWORD), ('Data2', wt.WORD), ('Data3', wt.WORD), ('Data4', ctypes.c_ubyte * 8)]

    class OBJECT_TYPE_LIST(ctypes.Structure):
        _fields_ = [('Level', wt.WORD), ('Sbz', wt.WORD), ('ObjectType', ctypes.POINTER(GUID))]

    _kernel.GetCurrentProcess.restype = wt.HANDLE
    _kernel.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel.CloseHandle.argtypes = [wt.HANDLE]
    _advapi.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    _advapi.DuplicateToken.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.POINTER(wt.HANDLE)]
    _advapi.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD,
                                            ctypes.POINTER(wt.DWORD)]
    _advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
    _advapi.ConvertStringSidToSidW.argtypes = [wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    _advapi.GetLengthSid.argtypes = [ctypes.c_void_p]
    _advapi.LookupAccountSidW.argtypes = [wt.LPCWSTR, ctypes.c_void_p, wt.LPWSTR, ctypes.POINTER(wt.DWORD),
                                          wt.LPWSTR, ctypes.POINTER(wt.DWORD), ctypes.POINTER(ctypes.c_int)]
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wt.LPCWSTR, wt.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    _advapi.MapGenericMask.argtypes = [ctypes.POINTER(wt.DWORD), ctypes.POINTER(GENERIC_MAPPING)]
    _advapi.AccessCheck.argtypes = [ctypes.c_void_p, wt.HANDLE, wt.DWORD, ctypes.POINTER(GENERIC_MAPPING),
                                    ctypes.c_void_p, ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD),
                                    ctypes.POINTER(wt.BOOL)]
    _advapi.AccessCheckByTypeResultList.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, wt.HANDLE, wt.DWORD, ctypes.POINTER(OBJECT_TYPE_LIST), wt.DWORD,
        ctypes.POINTER(GENERIC_MAPPING), ctypes.c_void_p, ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
    _advapi.SetFileSecurityW.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.c_void_p]

    TOKEN_QUERY, TOKEN_DUPLICATE = 0x0008, 0x0002
    SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY, SE_GROUP_INTEGRITY = 0x4, 0x10, 0x20

    def _token_handle(impersonation: bool = False) -> wt.HANDLE:
        h = wt.HANDLE()
        if not _advapi.OpenProcessToken(_kernel.GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, ctypes.byref(h)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not impersonation:
            return h
        dup = wt.HANDLE()
        ok = _advapi.DuplicateToken(h, 2, ctypes.byref(dup))     # 2 = SecurityImpersonation
        _kernel.CloseHandle(h)
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        return dup

    def _token_info(handle, info_class: int) -> ctypes.Array:
        size = wt.DWORD()
        _advapi.GetTokenInformation(handle, info_class, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        if not _advapi.GetTokenInformation(handle, info_class, buf, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buf

    def _psid_to_str(psid) -> str:
        out = wt.LPWSTR()
        if not _advapi.ConvertSidToStringSidW(psid, ctypes.byref(out)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return out.value
        finally:
            _kernel.LocalFree(out)

    _kernel.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    _kernel.OpenProcess.restype = wt.HANDLE
    _advapi.LookupPrivilegeNameW.argtypes = [wt.LPCWSTR, ctypes.c_void_p, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]

    def open_token(source='self') -> wt.HANDLE:
        """A query handle to a token (Lab 05): 'self' (this process), 'linked' (the other
        half of a UAC split token), or a process id. Close it with close_handle()."""
        if source == 'self':
            return _token_handle()
        if source == 'linked':
            own = _token_handle()
            try:
                buf = _token_info(own, 19)                         # TokenLinkedToken
                return wt.HANDLE(ctypes.c_void_p.from_buffer(buf).value)
            finally:
                _kernel.CloseHandle(own)
        process = _kernel.OpenProcess(0x1000, False, int(source))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not process:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            token = wt.HANDLE()
            if not _advapi.OpenProcessToken(process, TOKEN_QUERY, ctypes.byref(token)):
                raise ctypes.WinError(ctypes.get_last_error())
            return token
        finally:
            _kernel.CloseHandle(process)

    def close_handle(handle) -> None:
        _kernel.CloseHandle(handle)

    def token_user(source='self') -> str:
        """The user SID in a token (Lab 05)."""
        h = open_token(source)
        try:
            return _psid_to_str(SID_AND_ATTRIBUTES.from_buffer(_token_info(h, 1)).Sid)   # TokenUser
        finally:
            _kernel.CloseHandle(h)

    def token_groups(source='self') -> tuple[str, list[tuple[str, int]]]:
        """(user SID, [(group SID, attributes)...]) read straight from a token (Lab 05)."""
        h = open_token(source)
        try:
            user = _psid_to_str(SID_AND_ATTRIBUTES.from_buffer(_token_info(h, 1)).Sid)
            groups_buf = _token_info(h, 2)                                   # TokenGroups
            count = wt.DWORD.from_buffer(groups_buf).value
            offset = ctypes.sizeof(ctypes.c_void_p)                          # DWORD count, padded to pointer size
            entries = (SID_AND_ATTRIBUTES * count).from_buffer(groups_buf, offset)
            return user, [(_psid_to_str(e.Sid), e.Attributes) for e in entries]
        finally:
            _kernel.CloseHandle(h)

    def token_privileges(source='self') -> list[tuple[str, int]]:
        """[(privilege name, attributes)...] from a token (Lab 05)."""
        h = open_token(source)
        try:
            buf = _token_info(h, 3)                                          # TokenPrivileges
            count = wt.DWORD.from_buffer(buf).value
            out = []
            for i in range(count):                                           # LUID (8 bytes) + DWORD attributes
                luid = ctypes.addressof(buf) + 4 + 12 * i
                attributes = wt.DWORD.from_buffer(buf, 4 + 12 * i + 8).value
                name, size = ctypes.create_unicode_buffer(64), wt.DWORD(64)
                _advapi.LookupPrivilegeNameW(None, luid, name, ctypes.byref(size))
                out.append((name.value, attributes))
            return out
        finally:
            _kernel.CloseHandle(h)

    def token_dword(info_class: int, source='self') -> int:
        """A DWORD-sized token property, e.g. 18 = TokenElevationType (Lab 05)."""
        h = open_token(source)
        try:
            return wt.DWORD.from_buffer(_token_info(h, info_class)).value
        finally:
            _kernel.CloseHandle(h)

    def current_token(source='self') -> Token:
        """A token as a Token: enabled groups and deny-only groups separated (Lab 05)."""
        user, groups = token_groups(source)
        enabled = [s for s, a in groups if a & SE_GROUP_ENABLED and not a & SE_GROUP_INTEGRITY]
        deny_only = [s for s, a in groups if a & SE_GROUP_USE_FOR_DENY_ONLY]
        return Token(user, enabled, deny_only, name='you (this Python process)' if source == 'self' else str(source))

    def lookup_sid(sid: str) -> str | None:
        """'S-1-5-32-544' -> 'BUILTIN\\Administrators', or None if Windows cannot map it (Lab 04)."""
        psid = ctypes.c_void_p()
        if not _advapi.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
            n, d, use = wt.DWORD(256), wt.DWORD(256), ctypes.c_int()
            if not _advapi.LookupAccountSidW(None, psid, name, ctypes.byref(n), domain, ctypes.byref(d), ctypes.byref(use)):
                return None
            return redact(f'{domain.value}\\{name.value}' if domain.value else name.value)
        finally:
            _kernel.LocalFree(psid)

    def windows_sid_bytes(sid: str) -> bytes:
        """Ask Windows (ConvertStringSidToSid) for the binary form of a SID (Lab 04)."""
        psid = ctypes.c_void_p()
        if not _advapi.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(psid, _advapi.GetLengthSid(psid))
        finally:
            _kernel.LocalFree(psid)

    def _sd_from_sddl(sddl: str) -> ctypes.c_void_p:
        psd = ctypes.c_void_p()
        if not _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(psd), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return psd

    def windows_access_check(sddl: str, desired: int, mapping: str = 'file') -> tuple[bool, int]:
        """The real Win32 AccessCheck, run with this process's own token (Lab 06)."""
        gm = GENERIC_MAPPING(*GENERIC_MAPPINGS[mapping])
        psd = _sd_from_sddl(sddl)
        token = _token_handle(impersonation=True)
        try:
            want = wt.DWORD(desired)
            _advapi.MapGenericMask(ctypes.byref(want), ctypes.byref(gm))
            privileges, plen = (ctypes.c_byte * 256)(), wt.DWORD(256)
            granted, status = wt.DWORD(), wt.BOOL()
            if not _advapi.AccessCheck(psd, token, want, ctypes.byref(gm), privileges, ctypes.byref(plen),
                                       ctypes.byref(granted), ctypes.byref(status)):
                raise ctypes.WinError(ctypes.get_last_error())
            return bool(status.value), granted.value
        finally:
            _kernel.LocalFree(psd)
            _kernel.CloseHandle(token)

    def _guid(text: str) -> GUID:
        import uuid
        u = uuid.UUID(text)
        g = GUID(u.time_low, u.time_mid, u.time_hi_version)
        g.Data4[:] = list(u.bytes[8:])
        return g

    def windows_access_check_by_type(sddl: str, desired: int, object_types: list[tuple[int, str]],
                                     self_sid: str | None = None) -> list[tuple[bool, int]]:
        """The real AccessCheckByTypeResultList: one answer per node of an object-type tree (Lab 16).

        object_types is [(level, guid), ...] in tree order: level 0 is the object's class,
        level 1 a property set or extended right, level 2 a property inside a set.
        """
        gm = GENERIC_MAPPING(*GENERIC_MAPPINGS['ds'])
        psd = _sd_from_sddl(sddl)
        token = _token_handle(impersonation=True)
        guids = [_guid(g) for _, g in object_types]
        types = (OBJECT_TYPE_LIST * len(guids))()
        for i, ((level, _), g) in enumerate(zip(object_types, guids)):
            types[i].Level, types[i].Sbz, types[i].ObjectType = level, 0, ctypes.pointer(g)
        self_psid = ctypes.c_void_p()
        if self_sid:
            _advapi.ConvertStringSidToSidW(self_sid, ctypes.byref(self_psid))
        try:
            privileges, plen = (ctypes.c_byte * 256)(), wt.DWORD(256)
            granted, status = (wt.DWORD * len(guids))(), (wt.DWORD * len(guids))()
            if not _advapi.AccessCheckByTypeResultList(
                    psd, self_psid if self_sid else None, token, desired, types, len(guids), ctypes.byref(gm),
                    privileges, ctypes.byref(plen), granted, status):
                raise ctypes.WinError(ctypes.get_last_error())
            return [(status[i] == 0, granted[i]) for i in range(len(guids))]
        finally:
            _kernel.LocalFree(psd)
            _kernel.CloseHandle(token)
            if self_sid:
                _kernel.LocalFree(self_psid)

    def set_file_dacl(path: str, sddl: str, protect: bool = True) -> None:
        """Write a DACL to a file exactly as given, in the given order (Lab 06).

        Windows tools always sort ACEs into canonical order; this deliberately does not,
        so the labs can show what happens when the order is wrong. protect=True blocks inheritance.
        """
        psd = _sd_from_sddl(sddl)
        try:
            info = 0x4 | (0x80000000 if protect else 0x20000000)   # DACL + (UN)PROTECTED_DACL
            if not _advapi.SetFileSecurityW(path, info, psd):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            _kernel.LocalFree(psd)

    def win32_message(code: int) -> str:
        """The system's text for a Win32 error code or HRESULT, e.g. 5 -> 'Access is denied.' (Lab 10).
        IIS logs HRESULTs such as 0x8009030E as unsigned numbers (2148074254); both forms work."""
        if code > 0x7FFFFFFF:
            code -= 1 << 32
        return ctypes.FormatError(code).strip()

    _advapi.GetFileSecurityW.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    _advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.POINTER(wt.LPWSTR), ctypes.POINTER(wt.DWORD)]

    def get_sddl(path: str) -> str:
        """The owner, group and DACL of a file or folder as SDDL, exactly as stored (Lab 06).

        Read through the Win32 API rather than Get-Acl: Get-Acl's .Sddl is .NET's
        re-rendering of the ACL and can list the ACEs in a different order.
        """
        info, size = 0x1 | 0x2 | 0x4, wt.DWORD()          # OWNER | GROUP | DACL
        _advapi.GetFileSecurityW(path, info, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        if not _advapi.GetFileSecurityW(path, info, buf, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        out = wt.LPWSTR()
        if not _advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(buf, 1, info, ctypes.byref(out), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return out.value
        finally:
            _kernel.LocalFree(out)

    def make_lab_folder(name: str, sddl_dacl: str | None = None) -> str:
        """A fresh folder under %TEMP% for a lab, optionally with a protected DACL from SDDL (Lab 06).

        tempfile.mkdtemp is avoided on purpose: recent Pythons give its folders a
        private ACL, which would get in the way of the inheritance experiments.
        """
        import shutil
        import tempfile
        path = os.path.join(tempfile.gettempdir(), name)
        if os.path.exists(path):
            run('icacls', path, '/reset', '/T', '/Q')            # undo any deny ACEs left by a previous run
            shutil.rmtree(path)
        os.makedirs(path)
        if sddl_dacl:
            if sddl_dacl.startswith('D:('):
                # P = protected, AI = auto-inherited (as icacls writes it); AR asks NTFS to honour AI
                sddl_dacl = 'D:PARAI' + sddl_dacl[2:]
            set_file_dacl(path, sddl_dacl, protect=True)
        return path

    def grant(path: str, sid: str, rights: str = 'Modify', inheritance: str = 'ContainerInherit,ObjectInherit',
              kind: str = 'Allow') -> None:
        """Add an ACE for a SID through .NET, which, unlike icacls, accepts SIDs that do not
        resolve to an account on this machine, such as an application pool's (Lab 07)."""
        ps(f"""
            $item = Get-Item -LiteralPath '{path}'
            $acl = $item.GetAccessControl('Access')       # the DACL only: Set-Acl would also try the SACL
            $sid = New-Object Security.Principal.SecurityIdentifier '{sid}'
            $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, '{rights}', '{inheritance}', 'None', '{kind}')
            $acl.AddAccessRule($rule)
            $item.SetAccessControl($acl)""")

    def remove_lab_folder(path: str) -> None:
        """Delete a lab folder, first resetting any ACLs that could get in the way (Lab 07)."""
        import shutil
        if os.path.exists(path):
            run('icacls', path, '/reset', '/T', '/Q')
            shutil.rmtree(path)


# ---------------------------------------------------------------------------
# HTTP and HTTP.sys (Lab 08)
# ---------------------------------------------------------------------------

def http_raw(request, port: int = 8123, host: str = '127.0.0.1', timeout: float = 5) -> str:
    """Send bytes over a plain TCP connection and return everything the server sends back (Lab 08).

    A str request has its line endings turned into CRLF, as HTTP requires."""
    import socket
    if isinstance(request, str):
        request = request.replace('\r\n', '\n').replace('\n', '\r\n').encode('latin-1')
    chunks = []
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(request)
        while True:
            try:
                data = s.recv(65536)
            except (socket.timeout, ConnectionResetError):
                break
            if not data:
                break
            chunks.append(data)
    return b''.join(chunks).decode('latin-1')


_LISTENER_SCRIPT = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$l = New-Object System.Net.HttpListener
foreach ($p in $prefixes) { $l.Prefixes.Add($p) }
if ($auth) { $l.AuthenticationSchemes = [System.Net.AuthenticationSchemes]$auth }
$l.IgnoreWriteExceptions = $true
try { $l.Start() } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; "FAILED $($e.Message)"; exit 1 }
'READY'
while ($l.IsListening) {
    $ctx = $l.GetContext()
    $r = $ctx.Request
    $user = 'anonymous'; $extra = ''
    if ($ctx.User) {
        $id = $ctx.User.Identity
        $user = "$($id.Name) ($($id.AuthenticationType))"
        if ($id -is [System.Security.Principal.WindowsIdentity]) {
            $extra = "impersonation: $($id.ImpersonationLevel)`ngroups: $(($id.Groups | ForEach-Object { $_.Value }) -join ' ')`n"
        } elseif ($id -is [System.Net.HttpListenerBasicIdentity]) {
            $extra = "password received: $([bool]$id.Password)`n"
        }
    }
    $body = "listener: $name`nmethod: $($r.HttpMethod)`nraw url: $($r.RawUrl)`nurl: $($r.Url)`nhost: $($r.UserHostName)`nuser: $user`n$extra"
    $bytes = [Text.Encoding]::UTF8.GetBytes($body)
    $ctx.Response.ContentType = 'text/plain; charset=utf-8'
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.Close()
}
"""


class HttpSysListener:
    """A tiny web server in a background PowerShell process (Lab 08).

    It uses .NET's HttpListener, a thin wrapper over the HTTP.sys API: the same kernel
    driver, URL registration and routing IIS uses. Each response says which listener
    answered and what it saw. Use it in a with-block; leaving the block stops it.
    """

    def __init__(self, name: str, prefixes: list[str], auth: str | None = None):
        self.name, self.prefixes, self.auth = name, prefixes, auth
        self.proc = None

    def __enter__(self):
        quoted = ', '.join(f"'{p}'" for p in self.prefixes)
        script = f"$name = '{self.name}'\n$prefixes = @({quoted})\n$auth = '{self.auth or ''}'\n" + _LISTENER_SCRIPT
        encoded = base64.b64encode(script.encode('utf-16-le')).decode('ascii')
        self.proc = subprocess.Popen(
            ['powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf-8', errors='replace')
        first = self.proc.stdout.readline().strip()
        if first != 'READY':
            self.proc.kill()
            self.proc.wait()
            raise RuntimeError(first or _clean_ps_error(self.proc.stderr.read()))
        return self

    def __exit__(self, *exc):
        self.proc.kill()
        self.proc.wait()


# ---------------------------------------------------------------------------
# Active Directory: the contoso.test directory used in Labs 14-19
# ---------------------------------------------------------------------------

import datetime as _dt

CONTOSO_DN = 'DC=contoso,DC=test'
CONTOSO_SID = 'S-1-5-21-1004336348-1177238915-682003330'     # made up; the same as Lab 12's CONTOSO
CONTOSO_TODAY = _dt.datetime(2026, 12, 1, tzinfo=_dt.timezone.utc)   # "today" in the directory, for repeatable results

UAC = {0x1: 'SCRIPT', 0x2: 'ACCOUNTDISABLE', 0x8: 'HOMEDIR_REQUIRED', 0x10: 'LOCKOUT', 0x20: 'PASSWD_NOTREQD',
       0x40: 'PASSWD_CANT_CHANGE', 0x80: 'ENCRYPTED_TEXT_PWD_ALLOWED', 0x100: 'TEMP_DUPLICATE_ACCOUNT',
       0x200: 'NORMAL_ACCOUNT', 0x800: 'INTERDOMAIN_TRUST_ACCOUNT', 0x1000: 'WORKSTATION_TRUST_ACCOUNT',
       0x2000: 'SERVER_TRUST_ACCOUNT', 0x10000: 'DONT_EXPIRE_PASSWORD', 0x20000: 'MNS_LOGON_ACCOUNT',
       0x40000: 'SMARTCARD_REQUIRED', 0x80000: 'TRUSTED_FOR_DELEGATION', 0x100000: 'NOT_DELEGATED',
       0x200000: 'USE_DES_KEY_ONLY', 0x400000: 'DONT_REQ_PREAUTH', 0x800000: 'PASSWORD_EXPIRED',
       0x1000000: 'TRUSTED_TO_AUTH_FOR_DELEGATION', 0x4000000: 'PARTIAL_SECRETS_ACCOUNT'}

GROUP_TYPE = {0x1: 'BUILTIN', 0x2: 'GLOBAL', 0x4: 'DOMAIN_LOCAL', 0x8: 'UNIVERSAL', 0x80000000: 'SECURITY'}

# (name, ou, rid, userAccountControl, password age in days, last logon in days ago, extra attributes)
CONTOSO_USERS = [
    ('alice', 'Staff', 1201, 0x200, 30, 1, {'displayName': 'Alice Smith', 'department': 'Finance'}),
    ('bob', 'Staff', 1202, 0x200, 200, 2, {'displayName': 'Bob Jones', 'department': 'Sales'}),
    ('carol', 'Staff', 1203, 0x200, 10, 0, {'displayName': 'Carol White', 'department': 'HR'}),
    ('dave', 'Staff', 1204, 0x10200, 900, 3, {'displayName': 'Dave Brown', 'department': 'Finance', 'title': 'Finance Manager'}),
    ('erin', 'IT', 1205, 0x200, 45, 1, {'displayName': 'Erin Green', 'department': 'IT'}),
    ('frank', 'Staff', 1206, 0x202, 400, 380, {'displayName': 'Frank Old', 'department': 'Sales', 'description': 'left 2025'}),
    ('grace', 'Contractors', 1207, 0x200, 20, 120, {'displayName': 'Grace Temp', 'department': 'Finance', 'accountExpires': -30}),
    ('admin.erin', 'Admins', 1208, 0x200, 60, 5, {'displayName': 'Erin Green (admin)', 'adminCount': 1}),
    ('svc-reports', 'Service Accounts', 1301, 0x1010200, 1500, 0,
     {'servicePrincipalName': ['HTTP/web01', 'HTTP/web01.contoso.test'],
      'msDS-AllowedToDelegateTo': ['MSSQLSvc/sql01.contoso.test:1433', 'MSSQLSvc/sql01.contoso.test']}),
    ('svc-sql', 'Service Accounts', 1302, 0x10200, 2000, 0, {'servicePrincipalName': ['MSSQLSvc/sql01.contoso.test:1433',
                                                                                     'MSSQLSvc/sql01.contoso.test']}),
    ('svc-intranet', 'Service Accounts', 1303, 0x10200, 700, 0, {'servicePrincipalName': ['HTTP/intranet.contoso.test']}),
    ('svc-legacy', 'Service Accounts', 1304, 0x490200, 3000, 60,
     {'servicePrincipalName': ['HTTP/legacy.contoso.test'], 'description': 'old CRM - temp pwd Winter2019!'}),
]

# (name, ou, rid, uac, primaryGroupID, SPNs)
CONTOSO_COMPUTERS = [
    ('DC01', 'Domain Controllers', 1000, 0x82000, 516, ['ldap/dc01.contoso.test', 'HOST/dc01.contoso.test', 'HOST/DC01']),
    ('WEB01', 'Servers', 1101, 0x1000, 515, ['HOST/web01.contoso.test', 'HOST/WEB01', 'HTTP/intranet.contoso.test']),
    ('FS01', 'Servers', 1102, 0x1000, 515, ['HOST/fs01.contoso.test', 'HOST/FS01', 'cifs/fs01.contoso.test']),
    ('SQL01', 'Servers', 1103, 0x1000, 515, ['HOST/sql01.contoso.test', 'HOST/SQL01']),
]

# (name, ou, rid, scope, members: user names, computer names + '$', or group names)
CONTOSO_GROUPS = [
    ('Domain Admins', 'Users', 512, 'GLOBAL', ['admin.erin']),
    ('Domain Users', 'Users', 513, 'GLOBAL', []),           # members through primaryGroupID only (Lab 15)
    ('Domain Computers', 'Users', 515, 'GLOBAL', []),
    ('GG_Staff', 'Groups', 1401, 'GLOBAL', ['alice', 'bob', 'carol', 'dave', 'erin', 'frank']),
    ('GG_Finance', 'Groups', 1402, 'GLOBAL', ['alice', 'GG_Finance_Managers']),
    ('GG_Finance_Managers', 'Groups', 1403, 'GLOBAL', ['dave']),
    ('GG_HR', 'Groups', 1404, 'GLOBAL', ['carol']),
    ('GG_IT', 'Groups', 1405, 'GLOBAL', ['erin']),
    ('GG_Reports_Admins', 'Groups', 1406, 'GLOBAL', ['erin']),
    ('GG_Contractors', 'Groups', 1407, 'GLOBAL', ['grace']),
    ('GG_Web_Servers', 'Groups', 1408, 'GLOBAL', ['WEB01$']),
    ('UG_All_Finance', 'Groups', 1450, 'UNIVERSAL', ['GG_Finance']),
    ('DL_Intranet_Read', 'Groups', 1501, 'DOMAIN_LOCAL', ['GG_Staff', 'GG_Contractors']),
    ('DL_Reports_Read', 'Groups', 1502, 'DOMAIN_LOCAL', ['GG_Finance', 'GG_HR', 'DL_Reports_Modify']),
    ('DL_Reports_Modify', 'Groups', 1503, 'DOMAIN_LOCAL', ['GG_Reports_Admins']),
    ('DL_Finance_Share_Modify', 'Groups', 1504, 'DOMAIN_LOCAL', ['UG_All_Finance']),
]


def filetime(when: _dt.datetime) -> int:
    """A datetime as a Windows FILETIME: 100-nanosecond ticks since 1601-01-01 UTC (Lab 14)."""
    return int((when - _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)).total_seconds() * 10_000_000)


def contoso_directory():
    """An in-memory LDAP directory for contoso.test, built with ldap3's mock server and the
    offline schema of a Windows Server 2012 R2 domain controller (Labs 14-19).

    Real AD computes memberOf from the groups' member attributes; the mock does not,
    so this function writes both sides."""
    import uuid
    from ldap3 import Server, Connection, MOCK_SYNC, OFFLINE_AD_2012_R2
    server = Server('dc01.contoso.test', get_info=OFFLINE_AD_2012_R2)
    conn = Connection(server, user='CN=lab-bind,O=mock', password='lab', client_strategy=MOCK_SYNC)
    conn.strategy.add_entry('CN=lab-bind,O=mock', {'userPassword': 'lab', 'sn': 'bind'})   # outside the domain
    conn.bind()
    conn.add(CONTOSO_DN, 'domain', {'dc': 'contoso', 'objectSid': sid_to_bytes(CONTOSO_SID)})
    ous = ['Staff', 'IT', 'Contractors', 'Admins', 'Service Accounts', 'Groups', 'Servers', 'Domain Controllers']
    for ou in ous:
        conn.add(f'OU={ou},{CONTOSO_DN}', 'organizationalUnit', {'ou': ou})
    conn.add(f'CN=Users,{CONTOSO_DN}', 'container', {'cn': 'Users'})

    dn_of, member_of = {}, {}
    for name, ou, *_ in CONTOSO_USERS:
        dn_of[name] = f'CN={name},OU={ou},{CONTOSO_DN}'
    for name, ou, *_ in CONTOSO_COMPUTERS:
        dn_of[name + '$'] = f'CN={name},OU={ou},{CONTOSO_DN}'
    for name, ou, *_ in CONTOSO_GROUPS:
        dn_of[name] = f'CN={name},' + (f'CN={ou}' if ou == 'Users' else f'OU={ou}') + f',{CONTOSO_DN}'
    for name, _, _, _, members in CONTOSO_GROUPS:
        for m in members:
            member_of.setdefault(m, []).append(dn_of[name])

    def common(name, rid):
        dn = dn_of[name]
        return {'objectSid': sid_to_bytes(f'{CONTOSO_SID}-{rid}'),
                'objectGUID': uuid.uuid5(uuid.NAMESPACE_URL, dn).bytes_le,
                'memberOf': member_of.get(name, [])}

    for name, ou, rid, uac, pwd_age, logon_age, extra in CONTOSO_USERS:
        attrs = common(name, rid)
        attrs.update({'sAMAccountName': name, 'userPrincipalName': f'{name}@contoso.test', 'userAccountControl': uac,
                      'primaryGroupID': 513, 'pwdLastSet': filetime(CONTOSO_TODAY - _dt.timedelta(days=pwd_age)),
                      'lastLogonTimestamp': filetime(CONTOSO_TODAY - _dt.timedelta(days=logon_age)),
                      'accountExpires': 0x7FFFFFFFFFFFFFFF})
        for k, v in extra.items():
            attrs[k] = filetime(CONTOSO_TODAY + _dt.timedelta(days=v)) if k == 'accountExpires' else v
        conn.add(dn_of[name], ['top', 'person', 'organizationalPerson', 'user'], {k: v for k, v in attrs.items() if v != []})
    for name, ou, rid, uac, primary, spns in CONTOSO_COMPUTERS:
        attrs = common(name + '$', rid)
        attrs.update({'sAMAccountName': name + '$', 'dNSHostName': f'{name.lower()}.contoso.test', 'userAccountControl': uac,
                      'primaryGroupID': primary, 'servicePrincipalName': spns,
                      'pwdLastSet': filetime(CONTOSO_TODAY - _dt.timedelta(days=12))})
        conn.add(dn_of[name + '$'], ['top', 'person', 'organizationalPerson', 'user', 'computer'],
                 {k: v for k, v in attrs.items() if v != []})
    for name, ou, rid, scope, members in CONTOSO_GROUPS:
        group_type = {'GLOBAL': 0x2, 'DOMAIN_LOCAL': 0x4, 'UNIVERSAL': 0x8}[scope] | 0x80000000
        attrs = common(name, rid)
        attrs.update({'sAMAccountName': name, 'groupType': group_type - (1 << 32), 'member': [dn_of[m] for m in members]})
        if name == 'Domain Admins':
            attrs['adminCount'] = 1
        conn.add(dn_of[name], ['top', 'group'], {k: v for k, v in attrs.items() if v != []})
    return conn


def nested_groups(conn, dn: str) -> list[tuple[str, int]]:
    """Every group `dn` belongs to, directly or through nesting, with its depth (1 = direct),
    found breadth-first. The visited set matters: AD allows circular nesting (Lab 15)."""
    from ldap3 import BASE
    seen, out, frontier, depth = {dn}, [], [dn], 0
    while frontier:
        depth += 1
        nxt = []
        for current in frontier:
            conn.search(current, '(objectClass=*)', BASE, attributes=['memberOf'])
            for group in (conn.entries[0].memberOf.values if conn.entries and 'memberOf' in conn.entries[0] else []):
                if group not in seen:
                    seen.add(group)
                    out.append((group, depth))
                    nxt.append(group)
        frontier = nxt
    return out


WELL_KNOWN_NETWORK = ['S-1-1-0', 'S-1-5-11', 'S-1-5-2', 'S-1-5-15', 'S-1-5-32-545']   # Everyone, Authenticated
                                                    # Users, NETWORK, This Organization, BUILTIN\Users (on members)


def contoso_token(conn, account: str) -> Token:
    """The token a contoso.test account would get on a member server after a network logon
    (to IIS, say): its own SID, its primary group, every nested group, and well-known SIDs (Lab 15)."""
    from ldap3 import BASE, SUBTREE
    conn.search(CONTOSO_DN, f'(sAMAccountName={account})', SUBTREE, attributes=['objectSid', 'primaryGroupID'])
    entry = conn.entries[0]
    user_sid = entry.objectSid.value
    groups = [f'{CONTOSO_SID}-{int(entry.primaryGroupID.value)}'] if 'primaryGroupID' in entry and entry.primaryGroupID.value else []
    for group_dn, _ in nested_groups(conn, entry.entry_dn):
        conn.search(group_dn, '(objectClass=group)', BASE, attributes=['objectSid'])
        groups.append(conn.entries[0].objectSid.value)
    return Token(user_sid, groups + WELL_KNOWN_NETWORK, name=f'CONTOSO\\{account}')


def contoso_names(conn) -> dict:
    """SID -> CONTOSO\\name for every account and group in the directory, for friendly()."""
    from ldap3 import SUBTREE
    conn.search(CONTOSO_DN, '(objectSid=*)', SUBTREE, attributes=['objectSid', 'sAMAccountName'])
    return {e.objectSid.value: f'CONTOSO\\{e.sAMAccountName.value}' for e in conn.entries if e.sAMAccountName.value}


# ---------------------------------------------------------------------------
# Animations (all labs)
# ---------------------------------------------------------------------------

def save_animation(ani, filename: str, fps: int = 2, dpi: int = 80) -> str:
    """Render a matplotlib animation to a GIF under Misc/ and report where it went."""
    os.makedirs('Misc', exist_ok=True)
    path = os.path.join('Misc', filename)
    ani.save(path, writer='pillow', fps=fps, dpi=dpi)
    print(f'saved {path}  ({os.path.getsize(path) / 1e6:.2f} MB)')
    return path
