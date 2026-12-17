package cli

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestExecutableResultBackpressure(t *testing.T) {
	base := physicalTempDir(t)
	binary := filepath.Join(base, "latchlane")
	if output, err := exec.Command("go", "build", "-o", binary, "../../cmd/latchlane").CombinedOutput(); err != nil {
		t.Fatalf("build executable: %v: %s", err, output)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import ipaddress, json, os, subprocess, sys, time
binary, base, fixture_file = sys.argv[1:]
fixture = json.load(open(fixture_file))['parity_defaults']
keyfile = os.path.join(base, 'public-key')
with open(keyfile, 'w') as key: key.write(fixture['ssh_public_key'])
ownerfile = keyfile + '-owner'
with open(ownerfile, 'w') as key: key.write(fixture['owner_ssh_public_key'])
for action in ['init-new', 'init-idempotent', 'init-future', 'list', 'add', 'remove', 'remove-idempotent', 'hub', 'peer', 'png', 'prepare', 'init-warning', 'prepare-warning']:
    state = os.path.join(base, action)
    prefix = [binary, '--state-dir', state, '--non-interactive']
    # Allow CI scheduling and durable fixture writes; this probes lock release,
    # not command latency. A held lock still fails within this bounded budget.
    def run(args):
        result = subprocess.run(prefix+args, capture_output=True, timeout=10)
        assert result.returncode == 0, 'fixture command failed'
        return json.loads(result.stdout)
    expected_revision = 1
    if action not in ['init-new', 'init-future']:
        network = run(['init', '--tier', 'solo', '--json'])
        endpoint = str(ipaddress.ip_network(network['overlay_cidr']).broadcast_address+1)+':51820'
    if action in ['remove', 'remove-idempotent', 'peer', 'png']:
        run(['peer', 'add', 'phone', '--json'])
        expected_revision = 2
    if action == 'remove-idempotent':
        run(['peer', 'remove', 'phone', '--yes', '--json'])
        expected_revision = 3
    prepare = ['infra', 'prepare', '--iac', 'terraform', '--name', fixture['name'], '--ssh-public-key-file', keyfile, '--owner-ssh-public-key-file', ownerfile, '--admin-cidr', fixture['admin_cidrs'][0]]
    args = {
        'init-new': ['init', '--tier', 'solo', '--json'],
        'init-idempotent': ['init', '--json'],
        'init-future': ['init', '--tier', 'family', '--json'],
        'init-warning': ['init'],
        'list': ['peer', 'list', '--json'],
        'add': ['peer', 'add', 'phone', '--json'],
        'remove': ['peer', 'remove', 'phone', '--yes', '--json'],
        'remove-idempotent': ['peer', 'remove', 'phone', '--yes', '--json'],
        'hub': ['render', 'hub', '--json'],
        'peer': ['render', 'peer', 'phone', '--endpoint', endpoint] if action == 'peer' else [],
        'png': ['peer', 'qr', 'phone', '--endpoint', endpoint, '--output', os.path.join(state, 'qr.png')] if action == 'png' else [],
        'prepare': prepare+['--json'], 'prepare-warning': prepare,
    }[action]
    if action == 'add': expected_revision = 2
    if action == 'remove': expected_revision = 3
    r, w = os.pipe()
    child = None
    try:
        os.set_blocking(w, False)
        for chunk in [b'X'*4096, b'X']:
            while True:
                try: os.write(w, chunk)
                except BlockingIOError: break
        os.set_blocking(w, True)
        warning = action.endswith('warning')
        child = subprocess.Popen(prefix+args, stdout=subprocess.DEVNULL if warning else w,
            stderr=w if warning else subprocess.DEVNULL)
        deadline = time.monotonic()+10
        while not os.path.exists(os.path.join(state, 'state.json')):
            assert time.monotonic() < deadline, 'initial state not committed'
            time.sleep(.01)
        if action in ['hub', 'peer', 'png', 'prepare', 'prepare-warning']:
            artifact = {'hub':'rendered/wg0.conf', 'peer':'rendered/peers/phone.conf', 'png':'qr.png', 'prepare':'iac/inputs.tfvars.json', 'prepare-warning':'iac/inputs.tfvars.json'}[action]
            while not os.path.isfile(os.path.join(state, artifact)):
                assert time.monotonic() < deadline, 'artifact not completed before output'
                time.sleep(.01)
        if action == 'init-future':
            # Family state has no list command; idempotent init still takes its lock.
            metadata = run(['init', '--json'])
            assert metadata['tier'] == 'family'
        else:
            while True:
                metadata = run(['peer', 'list', '--json'])
                if metadata['revision'] == expected_revision: break
                assert time.monotonic() < deadline, 'expected commit missing'
                time.sleep(.01)
            if action == 'add': assert [p['name'] for p in metadata['peers']] == ['phone']
        # The writer remains blocked in a real full pipe while another CLI has
        # acquired the lock and read the committed public result.
        time.sleep(.1)
        assert child.poll() is None, 'result writer was not blocked'
    finally:
        if child is not None:
            if child.poll() is None: child.kill()
            child.wait(timeout=2)
        os.close(r)
        os.close(w)
`, binary, base, filepath.Join("..", "..", "infra", "digitalocean", "testdata", "input-cases.json"))
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("result backpressure: %v: %s", err, output)
	}
}
