from trex.stl import api
from scapy.all import Ether, IP, UDP


class STLImix(object):
    """IMIX profile with 3 streams of UDP packets:

    - 60 bytes
    - 590 bytes
    - 1514 bytes
    """

    ip_range = {
        "src": {"start": "192.0.2.1", "end": "192.0.2.254"},
        "dst": {"start": "203.0.113.1", "end": "203.0.113.254"},
    }
    imix_table = [
        {"size": 60, "pps": 7, "isg": 0},
        {"size": 590, "pps": 4, "isg": 0.1},
        {"size": 1514, "pps": 1, "isg": 0.2},
    ]

    def create_stream(self, size, pps, isg, vm, dport=53):
        base_pkt = Ether() / IP() / UDP(sport=45679, dport=dport)
        pad = max(0, size - len(base_pkt)) * "x"
        pkt = api.STLPktBuilder(pkt=base_pkt / pad, vm=vm)
        return api.STLStream(isg=isg, packet=pkt, mode=api.STLTXCont(pps=pps))

    def get_streams(self, **kwargs):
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
            self.create_stream(x["size"], x["pps"], x["isg"], vm)
            for x in self.imix_table
        ] + [
            # Add one latency stream
            api.STLStream(
                isg=0,
                packet=api.STLPktBuilder(
                    pkt=Ether() / IP() / UDP(sport=1025, dport=9) / ("x" * 100), vm=vm
                ),
                mode=api.STLTXCont(pps=100),
                flow_stats=api.STLFlowLatencyStats(0),
            )
        ]


def register():
    return STLImix()
