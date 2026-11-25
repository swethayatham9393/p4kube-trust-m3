"""
p4kube_recover.py - One-shot recovery of the P4Kube slice after a node reboot.

The slice reservation is still live, and all software is already installed on the
VMs. A reboot only wiped the *running* state:
  - dataplane interfaces / IPs / routes on all 13 nodes
  - the bmv2 P4 switch process (p4switch)
  - the routing controller (mycontroller.py)
  - k3s (server on master, agents on node1..node10)
  - the kubectl load-balancer plugin

This script brings all of that back, in the right order, with a check after each
phase. Nothing is reinstalled or rebuilt.

Usage (in a notebook cell):
    from p4kube_recover import recover
    recover()                      # builds its own fablib + loads 'Swetha_Slice'
    # or, if you already have the slice object:
    recover(slice=slice)

It returns the slice object so you can keep using it.
"""

import time

PROJECT_ID = 'a70de2f5-9e12-4b6b-b412-0ae1a2c553b0'
SLICE_NAME = 'Swetha_Slice'

# node_name -> last MAC byte (matches the setup notebook + mycontroller slice_info)
#   master=..01, node1=..02, ... node10=..11, client=..12
def _mac(node_name):
    if node_name == 'master':
        return '5E:00:00:00:00:01'
    if node_name == 'client':
        return '5E:00:00:00:00:12'
    return f'5E:00:00:00:00:{int(node_name[4:])+1:02d}'

def _index(node_name):
    # dataplane /24 for each node: master=10, node_i=10+i, client=21
    if node_name == 'master':
        return 10
    if node_name == 'client':
        return 21
    return 10 + int(node_name[4:])

def _sh(node, cmd, retry=5, interval=10):
    """Run a shell command on a FABlib node, returning stdout, retrying SSH hiccups."""
    out = node.execute(cmd, quiet=True, retry=retry, retry_interval=interval)
    return out[0] if isinstance(out, tuple) else (out or "")


# --------------------------------------------------------------------------------------
# Phases
# --------------------------------------------------------------------------------------

def phase1_network(slice):
    """Restore dataplane interfaces/IPs/routes on nodes, and gateway IPs on the switch."""
    print("=== PHASE 1: dataplane network ===")
    node_names = ['master'] + [f'node{i}' for i in range(1, 11)] + ['client']
    for name in node_names:
        node = slice.get_node(name)
        idx  = _index(name)
        mac  = _mac(name)
        iface = node.get_interface(f'{name}-if1-p1').get_os_interface()
        _sh(node,
            f'sudo ifconfig {iface} down; '
            f'sudo ip link set dev {iface} address {mac}; '
            f'sudo ip addr flush dev {iface}; '
            f'sudo ifconfig {iface} {idx}.0.0.2 netmask 255.255.255.0 up; '
            f'sudo ip route replace default via {idx}.0.0.1')
        print(f'  {name:7s} -> {idx}.0.0.2/24  gw {idx}.0.0.1')

    p4 = slice.get_node('p4switch')
    switch_ips = {'ms': '10.0.0.1', 'cs': '21.0.0.1'}
    for i in range(1, 11):
        switch_ips[f'n{i}s'] = f'{10+i}.0.0.1'
    for bridge, ip in switch_ips.items():
        iface = p4.get_interface(network_name=bridge).get_os_interface()
        _sh(p4, f'sudo ifconfig {iface} {ip} netmask 255.255.255.0 up')
        print(f'  switch {bridge:4s} -> {ip}')

    ping = _sh(slice.get_node('master'), 'ping -c 2 -W 2 10.0.0.1')
    ok = '0% packet loss' in ping or '1 received' in ping or '2 received' in ping
    print('  master -> switch(10.0.0.1):', 'OK' if ok else 'NO REPLY')
    return ok


def phase2_switch(slice):
    """Start the bmv2 P4 switch and install forwarding rules via mycontroller.py."""
    print("=== PHASE 2: P4 switch + controller ===")
    p4 = slice.get_node('p4switch')

    # port map: 1=ms(master), 2..11=n1s..n10s(node1..node10), 12=cs(client)
    bridges = ['ms'] + [f'n{i}s' for i in range(1, 11)] + ['cs']
    args = []
    for port, bridge in enumerate(bridges, start=1):
        osif = p4.get_interface(network_name=bridge).get_os_interface()
        args.append(f'--interface {port}@{osif}')
    iface_args = ' '.join(args)

    _sh(p4, 'sudo pkill -f simple_switch_grpc; sleep 2')
    _sh(p4,
        f'cd ~/P4Kube; '
        f'nohup sudo simple_switch_grpc {iface_args} build/p4kube.json '
        f'> ~/switch.log 2>&1 & sleep 4; echo started')
    up = _sh(p4, 'pgrep -a simple_switch_grpc || echo NONE')
    print('  simple_switch_grpc:', 'running' if 'NONE' not in up else 'FAILED (see ~/switch.log)')

    # controller runs once, installs the routing table, then exits
    ctl = _sh(p4, 'cd ~/P4Kube; python3 mycontroller.py 2>&1 | tail -5')
    print('  controller:', ctl.strip().splitlines()[-1] if ctl.strip() else '(no output)')
    return 'NONE' not in up


def phase3_k3s(slice, wait_s=200):
    """Start k3s server on master and agents on the workers; wait for nodes Ready."""
    print("=== PHASE 3: k3s cluster ===")
    master = slice.get_node('master')
    _sh(master, 'sudo systemctl start k3s')
    for i in range(1, 11):
        _sh(slice.get_node(f'node{i}'), 'sudo systemctl start k3s-agent')
    print('  k3s started; waiting for nodes to become Ready...')

    deadline = time.time() + wait_s
    ready = 0
    while time.time() < deadline:
        out = _sh(master, "kubectl get nodes --no-headers 2>/dev/null")
        lines = [l for l in out.splitlines() if l.strip()]
        ready = sum(1 for l in lines if ' Ready' in f' {l}')
        total = len(lines)
        print(f'    Ready {ready}/{total}')
        if total >= 11 and ready >= 11:
            break
        time.sleep(15)
    print('  nodes Ready:', ready)
    return ready


def phase4_plugin(slice):
    """(Re)build and start the kubectl load-balancer plugin in LOAD_AWARE mode."""
    print("=== PHASE 4: kubectl plugin ===")
    master = slice.get_node('master')
    _sh(master, """
pkill -f kubectl-p4_loadbalancer
export PATH="/home/ubuntu/P4Kube/kubectl-plugin:/usr/local/go/bin:$PATH"
cd /home/ubuntu/P4Kube/kubectl-plugin || exit 1
cp main.go_LOAD_AWARE main.go
grep -q 'pod.Namespace != "default"' main.go || \
  sed -i '/deploymentName := pod.Labels\\["app"\\]/i\\\\t\\tif pod.Namespace != "default" {{ continue }}' main.go
go build -o kubectl-p4_loadbalancer main.go
nohup ./kubectl-p4_loadbalancer > plugin.log 2>&1 &
sleep 3
""")
    up = _sh(master, 'pgrep -af kubectl-p4_loadbalancer || echo NONE')
    print('  plugin:', 'running' if 'NONE' not in up else 'FAILED (see plugin.log)')
    return 'NONE' not in up


def verify(slice):
    """Final end-to-end check: pods Running + a curl to the virtual IP from the client."""
    print("=== VERIFY ===")
    master = slice.get_node('master')
    pods = _sh(master, 'kubectl get pods -o wide 2>&1 | head -15')
    print(pods)
    curl = _sh(slice.get_node('client'), 'for i in 1 2 3 4 5; do curl -s -m 5 http://10.0.0.2/; echo; done')
    print('  client -> 10.0.0.2 (virtual IP):')
    print('   ', curl.replace("\n", " ").strip() or '(no response)')


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------

def recover(slice=None, do_verify=True):
    if slice is None:
        from fabrictestbed_extensions.fablib.fablib import FablibManager as fablib_manager
        fablib = fablib_manager(project_id=PROJECT_ID)
        slice = fablib.get_slice(SLICE_NAME)
        print(f"Loaded slice '{SLICE_NAME}'")

    net_ok   = phase1_network(slice)
    sw_ok    = phase2_switch(slice)
    ready    = phase3_k3s(slice)
    plug_ok  = phase4_plugin(slice)

    print("\n--- summary ---")
    print(f"  network reachable : {net_ok}")
    print(f"  switch running    : {sw_ok}")
    print(f"  nodes Ready       : {ready}/11")
    print(f"  plugin running    : {plug_ok}")

    if do_verify:
        verify(slice)
    print("\nRecovery done. If anything above is False/short, paste the output and we fix just that stage.")
    return slice


if __name__ == '__main__':
    recover()
