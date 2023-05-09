import dataclasses
from trex.stl import api
from scapy.all import Ether, IP, UDP, Dot1Q


@dataclasses.dataclass
class StreamProperties:
    pps: int
    size: int  # L2 size


class STLIPsec:
    """Bidirectional IMIX profile to test IPsec gateways."""

    # from ...
    ip_range = {
        "cmg": {"start": "77.77.77.1", "end": "77.77.77.1"},
        # 1000 clients: 7.0.3.232
        # 5000 clients: 7.0.19.136
        # 10000 clients: 7.0.39.16
        "clients": {"start": "7.0.0.1", "end": "7.0.39.16"},
    }
    macs = {
        "cmg": "6c:fe:54:47:6c:b8",
        "clients": "00:0c:c3:00:11:01",
    }
    vlans = {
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
        vm.var(
            name="cmg_ip",
            min_value=self.ip_range["cmg"]["start"],
            max_value=self.ip_range["cmg"]["end"],
            size=4,
            op="inc",
        )
        vm.var(
            name="clients_ip",
            min_value=self.ip_range["clients"]["start"],
            max_value=self.ip_range["clients"]["end"],
            size=4,
            op="inc",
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
                        src=self.ip_range["cmg"]["start"],
                        dst=self.ip_range["clients"]["start"],
                    )
                    / UDP(sport=1025, dport=9)
                    / ("x" * 100),
                ),
                mode=api.STLTXCont(pps=100),
                flow_stats=api.STLFlowLatencyStats(2 * port_id),
            ),
            api.STLStream(
                packet=api.STLPktBuilder(
                    pkt=Ether(dst=self.macs["clients"])
                    / Dot1Q(vlan=self.vlans["clients"][port_id])
                    / IP(
                        src=self.ip_range["clients"]["start"],
                        dst=self.ip_range["cmg"]["start"],
                    )
                    / UDP(sport=1025, dport=9)
                    / ("x" * 100),
                ),
                mode=api.STLTXCont(pps=100),
                flow_stats=api.STLFlowLatencyStats(2 * port_id + 1),
            ),
        ]


def register():
    return STLIPsec()
