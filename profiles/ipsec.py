import dataclasses
from trex.stl import api
from scapy.all import Ether, IP, UDP, Dot1Q


@dataclasses.dataclass
class StreamProperties:
    pps: int
    size: int  # L2 size
    vlan: int  # VLAN number


class STLIPsec:
    """Bidirectional IMIX profile to test IPsec gateways."""

    ip_range = {
        "src": {"start": "100.64.0.1", "end": "100.64.100.254"},
        "dst": {"start": "100.65.0.1", "end": "100.65.10.254"},
    }
    profiles: dict[str, list[StreamProperties]] = {
        "4g_upstream": [
            StreamProperties(size=114, pps=27991, vlan=607),
            StreamProperties(size=200, pps=5841, vlan=607),
            StreamProperties(size=491, pps=1807, vlan=607),
            StreamProperties(size=1000, pps=2488, vlan=607),
            StreamProperties(size=1428, pps=6039, vlan=607),
        ],
        "4g_downstream": [
            StreamProperties(size=120, pps=16960, vlan=608),
            StreamProperties(size=218, pps=9161, vlan=608),
            StreamProperties(size=438, pps=2960, vlan=608),
            StreamProperties(size=1075, pps=5619, vlan=608),
            StreamProperties(size=1398, pps=56458, vlan=608),
        ],
        "5g_upstream": [
            StreamProperties(size=113, pps=14171, vlan=607),
            StreamProperties(size=208, pps=3255, vlan=607),
            StreamProperties(size=477, pps=1135, vlan=607),
            StreamProperties(size=994, pps=2190, vlan=607),
            StreamProperties(size=1417, pps=4741, vlan=607),
        ],
        "5g_downstream": [
            StreamProperties(size=112, pps=7703, vlan=608),
            StreamProperties(size=221, pps=3320, vlan=608),
            StreamProperties(size=437, pps=1527, vlan=608),
            StreamProperties(size=1034, pps=3055, vlan=608),
            StreamProperties(size=1367, pps=55815, vlan=608),
        ],
    }

    def create_stream(self, vm, properties: StreamProperties):
        base_pkt = (
            Ether() / Dot1Q(vlan=properties.vlan) / IP() / UDP(sport=45679, dport=53)
        )
        pad = max(0, properties.size - len(base_pkt)) * "x"
        pkt = api.STLPktBuilder(pkt=base_pkt / pad, vm=vm)
        return api.STLStream(packet=pkt, mode=api.STLTXCont(pps=properties.pps))

    def get_streams(self, port_id=0, **kwargs):
        src = self.ip_range["src"]
        dst = self.ip_range["dst"]

        # Construct the base packet for the profile
        vm = api.STLVM()
        vm.var(
            name="src", min_value=src["start"], max_value=src["end"], size=4, op="inc"
        )
        vm.var(
            name="dst", min_value=dst["start"], max_value=dst["end"], size=4, op="inc"
        )
        vm.write(fv_name="src", pkt_offset="IP.src")
        vm.write(fv_name="dst", pkt_offset="IP.dst")
        vm.fix_chksum()

        # Create imix streams
        return [
            self.create_stream(vm, properties)
            for name, profile in self.profiles.items()
            for properties in profile
        ] + [
            # Add one latency stream
            api.STLStream(
                packet=api.STLPktBuilder(
                    pkt=Ether()
                    / Dot1Q(vlan=607)
                    / IP()
                    / UDP(sport=1025, dport=9)
                    / ("x" * 100),
                    vm=vm,
                ),
                mode=api.STLTXCont(pps=100),
                flow_stats=api.STLFlowLatencyStats(port_id),
            )
        ]


def register():
    return STLIPsec()
