package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"golang.org/x/term"

	"github.com/operatorworks/latchlane/internal/overlay"
	"github.com/operatorworks/latchlane/internal/qr"
	"github.com/operatorworks/latchlane/internal/state"
	"github.com/operatorworks/latchlane/internal/wgconfig"
)

type inputError string

func (e inputError) Error() string { return string(e) }

type command struct {
	json, nonInteractive bool
	directory            string
	out, diagnostics     io.Writer
}

type publicPeer struct {
	Name      string          `json:"name"`
	Address   netip.Addr      `json:"address"`
	PublicKey state.PublicKey `json:"public_key"`
}

type summary struct {
	Tier     string       `json:"tier"`
	IaC      string       `json:"iac"`
	Overlay  netip.Prefix `json:"overlay_cidr"`
	Hub      netip.Addr   `json:"hub_overlay_address"`
	Revision uint64       `json:"revision"`
	Warnings []string     `json:"warnings"`
	Peers    []publicPeer `json:"peers"`
}

type recorded struct {
	Status  string `json:"status"`
	Tier    string `json:"tier"`
	IaC     string `json:"iac"`
	Message string `json:"message"`
}

type artifact struct {
	Filename string `json:"filename"`
	Revision uint64 `json:"revision"`
}

func (c command) interactive() bool {
	return !c.nonInteractive && !c.json && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func view(p state.Peer) publicPeer { return publicPeer{p.Name, p.Address, p.Key.Public} }

func describe(s *state.State, warnings []string) summary {
	peers := make([]publicPeer, 0, len(s.Network.Peers))
	for _, p := range s.Network.Peers {
		peers = append(peers, view(p))
	}
	slices.SortFunc(peers, func(a, b publicPeer) int { return a.Address.Compare(b.Address) })
	return summary{s.Tier, s.IaC, s.Network.CIDR, overlay.Hub(s.Network.CIDR), s.Network.Revision, warnings, peers}
}

func planned(tier string) string {
	return strings.ToUpper(tier[:1]) + tier[1:] + " is planned. Latchlane recorded your choice."
}

func (c command) emit(value any) error {
	if c.json {
		return json.NewEncoder(c.out).Encode(value)
	}
	switch v := value.(type) {
	case recorded:
		_, err := fmt.Fprintln(c.out, v.Message)
		return err
	case summary:
		for _, warning := range v.Warnings {
			_, _ = fmt.Fprintln(c.diagnostics, warning)
		}
		if _, err := fmt.Fprintf(c.out, "%s (%s) %s hub %s revision %d\n", v.Tier, v.IaC, v.Overlay, v.Hub, v.Revision); err != nil {
			return err
		}
		for _, p := range v.Peers {
			if _, err := fmt.Fprintf(c.out, "%s %s %s\n", p.Name, p.Address, p.PublicKey); err != nil {
				return err
			}
		}
		return nil
	case artifact:
		_, err := fmt.Fprintf(c.out, "%s (revision %d)\n", v.Filename, v.Revision)
		return err
	case publicPeer:
		_, err := fmt.Fprintf(c.out, "%s %s %s\n", v.Name, v.Address, v.PublicKey)
		return err
	default:
		_, err := fmt.Fprintln(c.out, value)
		return err
	}
}

const usage = "Usage: latchlane [--state-dir ABSOLUTE_PATH] [--non-interactive] init | peer {add,remove,list,qr} | render {hub,peer} | infra prepare"

func Run(args []string, out, diagnostics io.Writer) int {
	c := command{out: out, diagnostics: diagnostics}
	for _, a := range args {
		if a == "--json" || a == "--json=true" {
			c.json = true
		}
	}
	err := c.run(args)
	if err == nil {
		return 0
	}
	code := 1
	message := "Operation failed. Check state permissions and use peer list to confirm the current revision before retrying."
	var invalid inputError
	var diagnostic publicError
	var statePath state.PathError
	if errors.As(err, &invalid) {
		code = 2
		message = invalid.Error()
	}
	if errors.As(err, &statePath) {
		message = statePath.Error()
		if statePath != state.ErrInvalidState {
			code = 2
		}
	}
	if errors.As(err, &diagnostic) {
		message = diagnostic.Error()
	}
	if c.json {
		_ = json.NewEncoder(diagnostics).Encode(map[string]string{"error": message})
	} else {
		_, _ = fmt.Fprintln(diagnostics, message)
	}
	return code
}

type publicError string

func (e publicError) Error() string { return string(e) }

func (c *command) run(args []string) error {
	global := flag.NewFlagSet("latchlane", flag.ContinueOnError)
	global.SetOutput(io.Discard)
	var explicitDirectory bool
	global.Func("state-dir", "absolute state directory", func(path string) error {
		c.directory, explicitDirectory = path, true
		return nil
	})
	global.BoolVar(&c.nonInteractive, "non-interactive", false, "disable prompts")
	if err := global.Parse(args); err != nil || global.NArg() == 0 {
		if errors.Is(err, flag.ErrHelp) {
			_, err := fmt.Fprintln(c.out, usage)
			return err
		}
		return inputError(usage)
	}
	args = global.Args()
	action := args[0]
	args = args[1:]
	switch action {
	case "peer", "render", "infra":
		if len(args) == 0 {
			return inputError(usage)
		}
		if args[0] == "--help" || args[0] == "-h" {
			_, err := fmt.Fprintln(c.out, usage)
			return err
		}
		action += " " + args[0]
		args = args[1:]
	}
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var jsonOutput bool
	if action != "peer qr" {
		flags.BoolVar(&jsonOutput, "json", false, "emit JSON")
	}
	var tier, iac, cidr, endpoint, output string
	var yes bool
	var infra prepareFlags
	switch action {
	case "init":
		flags.StringVar(&tier, "tier", "", "solo, family, team or company")
		flags.StringVar(&iac, "iac", "", "terraform or pulumi")
		flags.StringVar(&cidr, "overlay-cidr", "", "private IPv4 overlay")
	case "peer remove":
		flags.BoolVar(&yes, "yes", false, "confirm retirement")
	case "render peer", "peer qr":
		flags.StringVar(&endpoint, "endpoint", "", "hub IPv4:51820")
	case "peer add", "peer list", "render hub":
	case "infra prepare":
		infra.bind(flags)
	default:
		return inputError(usage)
	}
	if action == "peer qr" {
		flags.StringVar(&output, "output", "", "new absolute PNG path beneath state directory")
	}
	nameRequired := action == "peer add" || action == "peer remove" || action == "render peer" || action == "peer qr"
	name := ""
	if nameRequired && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err := fmt.Fprintf(c.out, "Usage: latchlane %s\n", action)
		flags.SetOutput(c.out)
		flags.PrintDefaults()
		return err
	} else if err != nil || flags.NArg() != 0 {
		return inputError("Invalid command arguments. Use --help.")
	}
	c.json = jsonOutput
	if nameRequired && !state.ValidName(name) {
		return inputError("Use a lowercase peer name of 1 to 15 letters, digits or hyphens, beginning with a letter or digit.")
	}
	if !explicitDirectory {
		parent := os.Getenv("XDG_STATE_HOME")
		if parent == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			parent = filepath.Join(home, ".local", "state")
		}
		c.directory = filepath.Join(parent, "latchlane")
	}
	if !filepath.IsAbs(c.directory) {
		return inputError("State directory must be absolute.")
	}
	if _, err := os.Lstat(filepath.Join(c.directory, "state.json")); errors.Is(err, fs.ErrNotExist) {
		if action != "init" {
			return inputError("Initialize state first.")
		}
		if tier == "" && c.interactive() {
			if err := huh.NewSelect[string]().Title("Who will use this network?").Options(huh.NewOption("Solo", "solo"), huh.NewOption("Family", "family"), huh.NewOption("Team", "team"), huh.NewOption("Company", "company")).Value(&tier).Run(); err != nil {
				return inputError("Initialization canceled.")
			}
		}
		if err := validateInitialOptions(tier, iac, cidr); err != nil {
			return err
		}
	}
	store, err := state.Open(c.directory)
	if err != nil {
		return err
	}
	defer store.Close()
	record, err := store.Load()
	if action == "init" {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return c.initialize(store, record, tier, iac, cidr)
	}
	if err != nil {
		return err
	}
	if record.Tier != "solo" {
		return inputError(planned(record.Tier))
	}
	n := record.Network
	index := slices.IndexFunc(n.Peers, func(p state.Peer) bool { return p.Name == name })
	retired := slices.ContainsFunc(n.Retired, func(p state.Lease) bool { return p.Name == name })
	peerPath := filepath.Join("rendered", "peers", name+".conf")
	switch action {
	case "peer list":
		return c.emit(describe(record, []string{}))
	case "peer add":
		if index >= 0 || retired {
			return inputError("Peer name is already active or retired.")
		}
		if len(n.Peers)+len(n.Retired) == len(overlay.Spokes(n.CIDR)) {
			return inputError("Overlay has no remaining peer addresses.")
		}
		peer, err := n.Add(name)
		if err != nil {
			return err
		}
		if err = store.Save(record); err != nil {
			return err
		}
		return c.emit(view(peer))
	case "peer remove":
		if index < 0 && !retired {
			return inputError("Unknown peer.")
		}
		if !yes {
			if !c.interactive() {
				return inputError("Peer removal requires --yes in script mode.")
			}
			if err := huh.NewConfirm().Title("Retire this peer?").Value(&yes).Run(); err != nil || !yes {
				return inputError("Peer removal canceled.")
			}
		}
		if index >= 0 {
			n.Retired = append(n.Retired, n.Peers[index].Lease)
			n.Peers = slices.Delete(n.Peers, index, index+1)
			n.Revision++
			if err := store.Save(record); err != nil {
				return err
			}
		} else if err := store.Sync(); err != nil {
			return err
		}
		if err := store.Remove(peerPath); err != nil {
			return publicError("Peer retirement is committed. Remove the protected peer export or retry cleanup, then deploy fresh hub config to revoke live access.")
		}
		reminder := "Deploy fresh hub config to revoke live access."
		if c.json {
			return c.emit(map[string]any{"name": name, "revision": n.Revision, "message": reminder})
		}
		return c.emit(reminder)
	case "render hub":
		return c.write(store, "rendered/wg0.conf", wgconfig.Hub(n), n.Revision)
	case "render peer", "peer qr":
		if index < 0 {
			return inputError("Unknown active peer.")
		}
		addr, err := wgconfig.Endpoint(endpoint)
		if err != nil {
			return inputError(err.Error())
		}
		if n.CIDR.Contains(addr.Addr()) {
			return inputError("Endpoint must be outside the overlay. Use the deployed hub endpoint.")
		}
		payload := wgconfig.Peer(n, n.Peers[index], addr)
		if action == "render peer" {
			return c.write(store, peerPath, payload, n.Revision)
		}
		if output == "" {
			if !c.interactive() {
				return inputError("QR requires an interactive terminal or --output.")
			}
			if err := qr.Display(payload); err != nil {
				return publicError("Unable to display QR in the alternate screen. Use --output in protected state.")
			}
			return nil
		}
		if !filepath.IsAbs(output) || filepath.Clean(output) != output {
			return inputError("QR output must be a canonical absolute path beneath state.")
		}
		rel, err := filepath.Rel(store.Path, output)
		if err != nil || !filepath.IsLocal(rel) || filepath.Ext(rel) != ".png" {
			return inputError("QR output must be a new .png file beneath state.")
		}
		data, err := qr.PNG(payload)
		if err != nil {
			return err
		}
		if err = store.Write(rel, data, true); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return publicError("QR output already exists. Choose a new PNG path.")
			}
			return err
		}
		return c.emit("Delete " + output + " after scanning.")
	case "infra prepare":
		return c.prepare(store, record, infra)
	default:
		return inputError(usage)
	}
}

func (c command) write(store *state.Store, name string, data []byte, revision uint64) error {
	if err := store.Write(name, data, false); err != nil {
		return err
	}
	return c.emit(artifact{filepath.Join(store.Path, name), revision})
}

func validateInitialOptions(tier, iac, cidr string) error {
	if !state.ValidTier(tier) {
		return inputError("Specify --tier solo, family, team or company.")
	}
	if iac != "" && !state.ValidIaC(iac) {
		return inputError("Specify --iac terraform or pulumi.")
	}
	if cidr != "" {
		if tier != "solo" {
			return inputError("Overlay configuration requires the solo tier.")
		}
		if _, err := overlay.Parse(cidr); err != nil {
			return inputError(err.Error())
		}
	}
	return nil
}

func (c command) initialize(store *state.Store, record *state.State, tier, iac, cidr string) error {
	if record != nil {
		if tier != "" && tier != record.Tier || iac != "" && iac != record.IaC ||
			cidr != "" && (record.Network == nil || cidr != record.Network.CIDR.String()) {
			return inputError("Initialization conflicts with recorded state. Use a new state directory to configure a different network.")
		}
	} else {
		if err := validateInitialOptions(tier, iac, cidr); err != nil {
			return err
		}
		if iac == "" {
			iac = "terraform"
		}
		record = &state.State{Version: 1, Tier: tier, IaC: iac, Initialized: time.Now().UTC()}
		if tier == "solo" {
			if cidr == "" {
				cidr = overlay.Default
			}
			p, err := overlay.Parse(cidr)
			if err != nil {
				return inputError(err.Error())
			}
			key, err := state.Generate()
			if err != nil {
				return err
			}
			record.Network = &state.Network{CIDR: p, Revision: 1, Hub: key}
		}
		if err := store.Save(record); err != nil {
			return err
		}
	}
	if record.Network == nil {
		return c.emit(recorded{"recorded_only", record.Tier, record.IaC, planned(record.Tier)})
	}
	return c.emit(describe(record, overlay.Warnings(record.Network.CIDR)))
}
