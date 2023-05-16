import dataclasses
import netaddr
from trex.stl import api
from scapy.all import Ether, IP, UDP, Dot1Q


@dataclasses.dataclass
class StreamProperties:
    pps: int
    size: int  # L2 size


@dataclasses.dataclass
class IPRange:
    start: str
    count: int


class STLIPsec:
    """Bidirectional IMIX profile to test IPsec gateways."""

    # from ...
    ip_range: dict[str, IPRange] = {
        "cmg": IPRange(start="77.77.77.1", count=1),
        "clients": IPRange(start="7.0.0.1", count=10000),
    }
    macs: dict[str, str] = {
        "cmg": "6c:fe:54:47:6c:b8",
        "clients": "00:0c:c3:00:11:01",
    }
    vlans: dict[str, list[int]] = {
        "cmg": [607, 617],
        "clients": [608, 618],
    }
    profiles: dict[str, list[StreamProperties]] = {
        # from ...
        "4g_clients": [
            StreamProperties(size=114, pps=27991),
            StreamProperties(size=200, pps=5841),
            StreamProperties(size=491, pps=1807),
            StreamProperties(size=1000, pps=2488),
            StreamProperties(size=1428, pps=6039),
        ],
        "4g_cmg": [
            StreamProperties(size=120, pps=16960),
            StreamProperties(size=218, pps=9161),
            StreamProperties(size=438, pps=2960),
            StreamProperties(size=1075, pps=5619),
            StreamProperties(size=1398, pps=56458),
        ],
        "5g_clients": [
            StreamProperties(size=113, pps=14171),
            StreamProperties(size=208, pps=3255),
            StreamProperties(size=477, pps=1135),
            StreamProperties(size=994, pps=2190),
            StreamProperties(size=1417, pps=4741),
        ],
        "5g_cmg": [
            StreamProperties(size=112, pps=7703),
            StreamProperties(size=221, pps=3320),
            StreamProperties(size=437, pps=1527),
            StreamProperties(size=1034, pps=3055),
            StreamProperties(size=1367, pps=55815),
        ],
    }

    def create_stream(self, port_id, source: str, properties: StreamProperties):
        # Construct the base packet for the profile
        vm = api.STLVM()
        cmg_count = self.ip_range["cmg"].count // len(self.vlans["cmg"])
        cmg_offset = cmg_count * port_id
        params = dict(
            min_value=str(netaddr.IPAddress(self.ip_range["cmg"].start) + cmg_offset),
            max_value=str(
                netaddr.IPAddress(self.ip_range["cmg"].start)
                + cmg_offset
                + cmg_count
                - (1 if cmg_count else 0)
            ),
        )
        print(params)
        vm.var(name="cmg_ip", size=4, op="inc", **params)
        clients_count = self.ip_range["clients"].count // len(self.vlans["clients"])
        clients_offset = clients_count * port_id
        params = dict(
            min_value=str(
                netaddr.IPAddress(self.ip_range["clients"].start) + clients_offset
            ),
            max_value=str(
                netaddr.IPAddress(self.ip_range["clients"].start)
                + clients_offset
                + clients_count
                - (1 if clients_count else 0)
            ),
        )
        print(params)
        vm.var(
            name="clients_ip",
            size=4,
            op="inc",
            **params,
        )
        if source == "clients":
            vm.write(fv_name="clients_ip", pkt_offset="IP.src")
            vm.write(fv_name="cmg_ip", pkt_offset="IP.dst")
        else:
            vm.write(fv_name="clients_ip", pkt_offset="IP.dst")
            vm.write(fv_name="cmg_ip", pkt_offset="IP.src")
        vm.fix_chksum()

        base_pkt = (
            Ether(
                dst=self.macs[source],
            )
            / Dot1Q(vlan=self.vlans[source][port_id])
            / IP()
            / UDP(sport=6000 if source == "clients" else 6001, dport=7000 + port_id)
        )
        pad = max(0, properties.size - len(base_pkt)) * "x"
        pkt = api.STLPktBuilder(pkt=base_pkt / pad, vm=vm)
        return api.STLStream(packet=pkt, mode=api.STLTXCont(pps=properties.pps))

    def get_streams(self, port_id, **kwargs):
        # Create imix streams
        return [
            self.create_stream(port_id, name.split("_")[1], properties)
            for name, profile in self.profiles.items()
            for properties in profile
        ] + [
            # Add two latency streams (one for each direction)
            api.STLStream(
                packet=api.STLPktBuilder(
                    pkt=Ether(dst=self.macs["cmg"])
                    / Dot1Q(vlan=self.vlans["cmg"][port_id])
                    / IP(
                        src=self.ip_range["cmg"].start,
                        dst=self.ip_range["clients"].start,
                    )
                    / UDP(sport=1025, dport=9)
                    / ("x" * 100),
                ),
                mode=api.STLTXCont(pps=100),
                flow_stats=api.STLFlowLatencyStats(len(self.vlans["cmg"]) * port_id),
            ),
            api.STLStream(
                packet=api.STLPktBuilder(
                    pkt=Ether(dst=self.macs["clients"])
                    / Dot1Q(vlan=self.vlans["clients"][port_id])
                    / IP(
                        src=self.ip_range["clients"].start,
                        dst=self.ip_range["cmg"].start,
                    )
                    / UDP(sport=1025, dport=9)
                    / ("x" * 100),
                ),
                mode=api.STLTXCont(pps=100),
                flow_stats=api.STLFlowLatencyStats(
                    len(self.vlans["clients"]) * port_id + 1
                ),
            ),
        ]


def register():
    return STLIPsec()
