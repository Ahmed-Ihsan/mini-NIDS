"""V1.10 capture-interface selection — default-route follower.

Provenance
# origin:   new — V1.10 automatic capture-interface selection
# source:   n/a
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module (2026-10-06, V1.10). The live service was pinned
#           to one interface (-i wlp0s20f3) while the machine's traffic
#           moved to a USB Ethernet adapter — the service kept capturing
#           an idle link, and Suricata (the teacher) stayed on it too.
#           Pure, dependency-free selection law shared by the CLI
#           (-i auto, --iface-follow-s, `nids.cli iface`), the runtime
#           follow watcher below and the root Suricata dispatcher
#           (service/suricata-iface-dispatcher.sh — same exclusions,
#           implemented in sh): /proc/net/route IPv4 default routes
#           (Destination 00000000, RTF_UP flag set), lowest metric
#           wins, ties broken by interface name, virtual/container
#           interfaces (lo, docker*, br-*, virbr*, veth*, vnet*) and
#           VPN tunnels (tun*, tap*, wg*, tailscale*, zt* — 2026-10-07
#           review fix) never qualify, nothing qualifying -> None
#           (never an error).
#           IfaceFollowWatcher is the debounced follow thread: a
#           DIFFERENT non-None resolution on 2 consecutive checks
#           writes ONE iface_changed loop event and sets the run's
#           stop event — the run shuts down through the normal clean
#           path and cmd_live returns exit 75 for the systemd restart
#           on the new interface. None (no route) never switches.
#           Contract: PRODUCT_CONTRACTS.md section 8.3.
#           2026-10-11 (application logging): resolve_default_iface
#           logs iface.resolved at DEBUG; the watcher logs a confirmed
#           switch as iface.switched at INFO (live-only, rare) and the
#           previously silent probe / evidence-sink failures at
#           WARNING. Resolution, debounce and exit law are unchanged.
"""
import fnmatch
import logging
import threading
from pathlib import Path

from . import logsetup

log = logging.getLogger(__name__)

ROUTE_PATH = "/proc/net/route"
RTF_UP = 0x1

# Virtual/container interfaces never carry the default route we want
# to follow (same list as the dispatcher script). VPN tunnels are
# excluded too (2026-10-07 review fix): a VPN that installs a lower-
# metric default route would otherwise move the capture (and Suricata)
# onto decrypted tunnel traffic, blind to the physical LAN link.
EXCLUDED_IFACE_PATTERNS = ("lo", "docker*", "br-*", "virbr*",
                           "veth*", "vnet*",
                           "tun*", "tap*", "wg*", "tailscale*", "zt*")

# --iface-follow-s default under -i auto (seconds).
DEFAULT_FOLLOW_S = 30.0


def _excluded(iface):
    return any(fnmatch.fnmatchcase(iface, pat)
               for pat in EXCLUDED_IFACE_PATTERNS)


def parse_default_routes(text):
    """Parse /proc/net/route content -> [(iface, metric), ...] for the
    IPv4 default routes: Destination 00000000 with the RTF_UP flag
    set. The header line and every malformed/down/non-default line are
    skipped; garbage in -> []. Exclusion is pick_iface's job, not
    ours."""
    routes = []
    if not isinstance(text, str):
        return routes
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 7:
            continue
        iface, dest, flags, metric = (fields[0], fields[1],
                                      fields[3], fields[6])
        if dest != "00000000":
            continue
        try:
            flag_bits = int(flags, 16)
            metric_val = int(metric, 10)
        except ValueError:
            continue
        if not flag_bits & RTF_UP:
            continue
        routes.append((iface, metric_val))
    return routes


def pick_iface(routes):
    """The lowest-metric interface, ties broken by name, EXCLUDING the
    virtual/container patterns above. None when nothing qualifies."""
    best = None
    for iface, metric in routes or []:
        if _excluded(iface):
            continue
        key = (metric, iface)
        if best is None or key < best:
            best = key
    return best[1] if best is not None else None


def resolve_default_iface(route_path=ROUTE_PATH):
    """The interface carrying the IPv4 default route, or None.
    Never raises: an unreadable/missing/malformed table is None."""
    try:
        text = Path(route_path).read_text()
    except (OSError, ValueError, UnicodeDecodeError):
        log.debug("route table unreadable", exc_info=True,
                  extra=logsetup.ev("iface.route_unreadable",
                                    path=str(route_path)))
        return None
    iface = pick_iface(parse_default_routes(text))
    log.debug("default-route iface", extra=logsetup.ev(
        "iface.resolved", iface=iface))
    return iface


class IfaceFollowWatcher(threading.Thread):
    """Debounced default-route follower for -i auto runs (daemon).
    Every follow_s seconds the injected resolver runs; a DIFFERENT
    non-None interface on 2 CONSECUTIVE checks (one flap never
    switches; a None resets the debounce) writes ONE iface_changed
    loop event via sink() and sets run_stop (the RUN's stop event) —
    the clean shutdown path does the rest (report + pointer; cmd_live
    returns 75). check_once() is the single deterministic step (tests
    call it directly; run() loops it)."""

    def __init__(self, current_iface, follow_s, run_stop, sink,
                 runtime_version, resolver=None):
        super().__init__(daemon=True)
        self.current_iface = current_iface
        self.follow_s = float(follow_s)
        self.run_stop = run_stop
        self.sink = sink
        self.runtime_version = runtime_version
        self.resolve = resolver or resolve_default_iface
        self.switched_to = None
        self._candidate = None
        self._watch_stop = threading.Event()

    def stop(self):
        self._watch_stop.set()

    def _resolve_safe(self):
        try:
            return self.resolve()
        except Exception:
            log.warning("iface probe failed", exc_info=True)
            return None            # a failing probe never kills the run

    def check_once(self):
        """ONE resolution + debounce step. Done (already switched or
        stopped) -> no-op."""
        if self.switched_to is not None or self._watch_stop.is_set():
            return
        iface = self._resolve_safe()
        if iface is None or iface == self.current_iface:
            self._candidate = None     # None (no route) never switches
            return
        if iface == self._candidate:   # second consecutive -> switch
            self.switched_to = iface
            try:
                self.sink({"type": "iface_changed",
                           "from": self.current_iface,
                           "to": iface,
                           "runtime_version": self.runtime_version})
            except Exception:          # evidence is best effort; switch on
                log.warning("iface_changed event not written", exc_info=True)
            log.info("capture interface moved", extra=logsetup.ev(
                "iface.switched", from_iface=self.current_iface,
                to_iface=iface))
            self.run_stop.set()
            return
        self._candidate = iface        # first sighting: wait for confirm

    def run(self):
        while not self._watch_stop.wait(self.follow_s):
            self.check_once()
            if self.switched_to is not None:
                return
