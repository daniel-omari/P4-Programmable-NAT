"""Public port allocation for the PAT switch. Plain Python, so it can be tested without a network."""
from __future__ import annotations


class NoFreePort(Exception):
    pass


class PortPool:
    """Gives every internal (protocol, address, port) its own public port.

    A host keeps its own port number when nobody else has it, as most home routers do. If it's
    taken, it gets one from the dynamic range. Flows from the same internal port to different
    servers share one public port, and it's freed when the last of those flows ends.
    """

    def __init__(self, first: int = 49152, last: int = 65535):
        self.first, self.last = first, last
        self._next = first
        self._owner: dict[tuple[int, int], tuple[str, int]] = {}  # (proto, public port) -> internal
        self._public: dict[tuple[int, str, int], int] = {}        # (proto, internal) -> public port
        self._flows: dict[tuple[int, int], int] = {}              # flows using each public port
        self.reserved: set[int] = set()                           # ports used by port forwarding

    def acquire(self, proto: int, ip: str, port: int) -> int:
        public = self._public.get((proto, ip, port))
        if public is None:
            public = port if self._free(proto, port) else self._scan(proto)
            self._public[proto, ip, port] = public
            self._owner[proto, public] = (ip, port)
        self._flows[proto, public] = self._flows.get((proto, public), 0) + 1
        return public

    def release(self, proto: int, public: int) -> None:
        self._flows[proto, public] -= 1
        if self._flows[proto, public] == 0:
            del self._flows[proto, public]
            ip, port = self._owner.pop((proto, public))
            del self._public[proto, ip, port]

    def in_use(self, public: int) -> bool:
        """True if any host's traffic is using this public port, in any protocol with ports."""
        return any((proto, public) in self._owner for proto in (6, 17))

    def _free(self, proto: int, public: int) -> bool:
        # ICMP identifiers live in their own number space, so forwarded ports don't affect them.
        return (proto, public) not in self._owner and (proto == 1 or public not in self.reserved)

    def _scan(self, proto: int) -> int:
        size = self.last - self.first + 1
        for _ in range(size):
            candidate = self._next
            self._next = self.first + (candidate - self.first + 1) % size
            if self._free(proto, candidate):
                return candidate
        raise NoFreePort(f"all {size} dynamic ports are in use")
