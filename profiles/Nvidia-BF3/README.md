# fastSwan TRex-Runner profiles
In this directory you will find TRex-Runner profiles used to bench fastSwan solution.
Detailed informations about the setup can be found here : [fastSwan NVidia Bluefield-3 Benchmark](https://fastswan.org/Nvidia-Bluefield-3-Benchmark/)
We will use terminology used in fastSwan link to reference 'Test' scenario.

## Content
- 'imix-cx.py'           : Simple unidirectional debug profiles
- 'ipsec-cx-2ports.py'   : Bidirectional profile using 2 ports. Used in Test{0,1,2,3}
- 'ipsec-cx-4ports.py'   : Bidirectional profile using 4 ports. Used in Test4
- 'trex_cfg.yaml-single' : 2 ports L3 TRex configuration file
- 'trex_cfg.yaml-multi'  : 4 ports L3 TRex configuration file

## Usage

Trex-Runner workflow is a 3 steps process. Example of usage for Test4 :

**1. Start TRex**

In a terminal launch TRex :
```
* ./t-rex-64 -i -stl
```

**2. Run the test**

In another terminal launch 'trex-runner' :

```
$ ./trex-run run --output-directory output --name "500 Tunnels"     \
                 --multiplier 38gbps --steps 20 --tx-ports=0,1,2,3  \
                 --rx-ports=0,1,2,3 profiles/ipsec-cx-multi.py      \
                 --host 127.0.0.1
```

> [!Note]
> Running multiple times with the command "trex-run" will augment the output directory with "--name" data. This allows you to display multiple graphs on the same output graph.

**3. Generate Graph**

```
$ ./trex-run --debug plot --title "[BlueField-3 + strongSwan + fastSwan]: 4TX/4RX Routed"   \
             --input-directory=output --format png --max-latency=0.001 --max-drop-latency=8 \
             --max-drop-rx=5
```

