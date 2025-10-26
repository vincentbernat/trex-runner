# SPDX-License-Identifier: AGPL-3.0-or-later
#
# fastSwan benchmark TRex-Runner profile file
#
import dataclasses
import netaddr
from trex.stl import api
from scapy.all import Ether, IP, UDP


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
        "cmg": IPRange(start="16.0.0.1", count=20),
        "clients": IPRange(start="48.0.0.1", count=1000),
        "cmg1": IPRange(start="17.0.0.1", count=20),
        "clients1": IPRange(start="49.0.0.1", count=1000),
    }
    profiles_clients: dict[str, list[StreamProperties]] = {
        # TX profile
        "4g": [
            StreamProperties(size=114, pps=27991),
            StreamProperties(size=200, pps=5841),
            StreamProperties(size=491, pps=1807),
            StreamProperties(size=1000, pps=2488),
            StreamProperties(size=1428, pps=6039),
        ],
        "5g": [
            StreamProperties(size=113, pps=14171),
            StreamProperties(size=208, pps=3255),
            StreamProperties(size=477, pps=1135),
            StreamProperties(size=994, pps=2190),
            StreamProperties(size=1417, pps=4741),
        ],
    }
    profiles_cmg: dict[str, list[StreamProperties]] = {
        # TX profile
        "4g": [
            StreamProperties(size=120, pps=16960),
            StreamProperties(size=218, pps=9161),
            StreamProperties(size=438, pps=2960),
            StreamProperties(size=1075, pps=5619),
            StreamProperties(size=1398, pps=56458),
        ],
        "5g": [
            StreamProperties(size=112, pps=7703),
            StreamProperties(size=221, pps=3320),
            StreamProperties(size=437, pps=1527),
            StreamProperties(size=1034, pps=3055),
            StreamProperties(size=1367, pps=55815),
        ],
    }

    def create_stream(self, port_id, properties: StreamProperties, vm):
        base_pkt = Ether() / IP() / UDP(sport=6000 + port_id, dport=7000 + port_id)
        pad = max(0, properties.size - len(base_pkt)) * "x"
        pkt = api.STLPktBuilder(pkt=base_pkt / pad, vm=vm)
        return api.STLStream(packet=pkt, mode=api.STLTXCont(pps=properties.pps))

    def get_streams(self, port_id, **kwargs):
        # Construct the base packet for the profile
        vm = api.STLVM()

        if (port_id == 0 or port_id == 1):
            cmg_count = self.ip_range["cmg"].count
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
            vm.var(name="cmg_ip", size=4, op="inc", **params)
            clients_count = self.ip_range["clients"].count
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
            vm.var(name="clients_ip", size=4, op="inc", **params)
        elif (port_id == 2 or port_id == 3):
            cmg_count = self.ip_range["cmg1"].count
            cmg_offset = cmg_count * (port_id - 2)
            params = dict(
                min_value=str(netaddr.IPAddress(self.ip_range["cmg1"].start) + cmg_offset),
                max_value=str(
                    netaddr.IPAddress(self.ip_range["cmg1"].start)
                    + cmg_offset
                    + cmg_count
                    - (1 if cmg_count else 0)
                ),
            )
            vm.var(name="cmg_ip", size=4, op="inc", **params)
            clients_count = self.ip_range["clients1"].count
            clients_offset = clients_count * (port_id - 2)
            params = dict(
                min_value=str(
                    netaddr.IPAddress(self.ip_range["clients1"].start) + clients_offset
                ),
                max_value=str(
                    netaddr.IPAddress(self.ip_range["clients1"].start)
                    + clients_offset
                    + clients_count
                    - (1 if clients_count else 0)
                ),
            )
            vm.var(name="clients_ip", size=4, op="inc", **params)

        if port_id == 0 or port_id == 2:
            profiles = self.profiles_cmg
            vm.write(fv_name="cmg_ip", pkt_offset="IP.src")
            vm.write(fv_name="clients_ip", pkt_offset="IP.dst")
        elif port_id == 1 or port_id == 3:
            profiles = self.profiles_clients
            vm.write(fv_name="clients_ip", pkt_offset="IP.src")
            vm.write(fv_name="cmg_ip", pkt_offset="IP.dst")
        vm.fix_chksum()

        # Create imix streams
        return [
            self.create_stream(port_id, properties, vm)
            for name, profile in profiles.items()
            for properties in profile
        ] + [
            # Add one latency stream
            api.STLStream(
                packet=api.STLPktBuilder(
                    pkt=Ether() / IP() / UDP(sport=1025, dport=9) / ("!" * 700), vm=vm
                ),
                mode=api.STLTXCont(pps=100),
                flow_stats=api.STLFlowLatencyStats(port_id),
            )
        ]

def register():
    return STLIPsec()
