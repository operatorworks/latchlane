package cli

import (
	"bufio"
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
	"strconv"
	"strings"
	"time"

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

// Only public DTOs can cross the locked operation boundary.
type publicResult interface{ publicResult() }

func (summary) publicResult()    {}
func (recorded) publicResult()   {}
func (artifact) publicResult()   {}
func (publicPeer) publicResult() {}
func (prepared) publicResult()   {}

type notice string

func (notice) publicResult() {}

type retired struct {
	Name     string `json:"name"`
	Revision uint64 `json:"revision"`
	Message  string `json:"message"`
}

func (retired) publicResult() {}

func (c command) interactive() bool {
	return !c.nonInteractive && !c.json && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func (c command) prompt(message string) (string, error) {
	if !c.interactive() {
		return "", inputError("An interactive terminal is required.")
	}
	if _, err := fmt.Fprint(c.out, message); err != nil {
		return "", err
	}
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.ToLower(strings.TrimSpace(answer)), err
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

func (c command) warn(warnings []string) {
	for _, warning := range warnings {
		_, _ = fmt.Fprintln(c.diagnostics, warning)
	}
}

func (c command) emit(value publicResult) error {
	if c.json {
		return json.NewEncoder(c.out).Encode(value)
	}
	switch v := value.(type) {
	case recorded:
		_, err := fmt.Fprintln(c.out, v.Message)
		return err
	case summary:
		c.warn(v.Warnings)
		if _, err := fmt.Fprintf(c.out, "%s (%s) %s hub %s revision %d\n", v.Tier, v.IaC, v.Overlay, v.Hub, v.Revision); err != nil {
			return err
		}
		for _, p := range v.Peers {
			if _, err := fmt.Fprintf(c.out, "%s %s %s\n", p.Name, p.Address, p.PublicKey); err != nil {
				return err
			}
		}
		return nil
	case prepared:
		c.warn(v.Warnings)
		_, err := fmt.Fprintf(c.out, "%s public inputs: %s (overlay hub %s)\n", v.IaC, v.Filename, v.Hub)
		return err
	case artifact:
		_, err := fmt.Fprintf(c.out, "%s (revision %d)\n", v.Filename, v.Revision)
		return err
	case retired:
		_, err := fmt.Fprintln(c.out, v.Message)
		return err
	case publicPeer:
		_, err := fmt.Fprintf(c.out, "%s %s %s\n", v.Name, v.Address, v.PublicKey)
		return err
	default:
		_, err := fmt.Fprintln(c.out, value)
		return err
	}
}

const usage = "Usage: latchlane [--state-dir ABSOLUTE_PATH] [--non-interactive] init | peer {add,remove,list,qr} | render {hub,peer} | infra {prepare,validate,validate-inputs}"

func Run(args []string, out, diagnostics io.Writer) int {
	c := command{out: out, diagnostics: diagnostics}
	err := c.run(args)
	if err == nil {
		return 0
	}
	// Operational TTY failures must not write diagnostics back into a full TTY.
	if errors.Is(err, qr.ErrTerminalIO) {
		return 1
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
	switch {
	case errors.Is(err, state.ErrDuplicatePeer):
		code, message = 2, "Peer name is already active or retired."
	case errors.Is(err, state.ErrNoPeerAddress):
		code, message = 2, "Overlay has no remaining peer addresses."
	case errors.Is(err, state.ErrUnknownPeer):
		code, message = 2, "Unknown peer."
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

func jsonAfterArgumentError(flags *flag.FlagSet, remaining []string) bool {
	jsonOutput := false
	if flags.Lookup("json") == nil {
		return false
	}
	for len(remaining) > 0 {
		arg := remaining[0]
		remaining = remaining[1:]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		name, value, assigned := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		if name == "json" {
			if !assigned {
				jsonOutput = true
			} else if parsed, err := strconv.ParseBool(value); err == nil {
				jsonOutput = parsed
			}
		} else if option := flags.Lookup(name); option != nil && !assigned && len(remaining) > 0 {
			if boolean, ok := option.Value.(interface{ IsBoolFlag() bool }); !ok || !boolean.IsBoolFlag() {
				remaining = remaining[1:]
			}
		}
	}
	return jsonOutput
}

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
		c.json = jsonAfterGlobalError(global, args)
		return inputError(usage)
	}
	args = global.Args()
	dispatchArgs := args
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
	var options commandOptions
	if !bindActionFlags(flags, action, &options) {
		c.json = jsonAfterArgumentError(flags, dispatchArgs)
		return inputError(usage)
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
	} else if err != nil {
		c.json = jsonAfterArgumentError(flags, args)
		return inputError("Invalid command arguments. Use --help.")
	}
	c.json = jsonOutput
	tier, iac, cidr := options.tier, options.iac, options.cidr
	endpoint, output, yes := options.endpoint, options.output, options.yes
	inputsFile, infra := options.inputsFile, options.infra
	if flags.NArg() != 0 {
		c.json = jsonAfterArgumentError(flags, args)
		return inputError("Invalid command arguments. Use --help.")
	}
	if nameRequired && !state.ValidName(name) {
		return inputError("Use a lowercase peer name of 1 to 15 letters, digits or hyphens, beginning with a letter or digit.")
	}
	outputSet := false
	emptyInitialOption := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "output" {
			outputSet = true
		}
		if action == "init" && ((f.Name == "tier" && tier == "") || (f.Name == "iac" && iac == "") || (f.Name == "overlay-cidr" && cidr == "")) {
			emptyInitialOption = true
		}
	})
	if emptyInitialOption {
		return inputError("Explicit initialization options must be nonempty.")
	}
	if outputSet && output == "" {
		return inputError("QR output must be a nonempty file path.")
	}
	if action == "infra validate" {
		return c.validateLegacyInputs(inputsFile)
	}
	if action == "infra validate-inputs" {
		return c.validateInputs(inputsFile)
	}
	if !explicitDirectory {
		parent := os.Getenv("XDG_STATE_HOME")
		if parent == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			if !canonicalDefaultBase(home) {
				return inputError("Default state base must use a canonical absolute path.")
			}
			parent = filepath.Join(home, ".local", "state")
		} else if !canonicalDefaultBase(parent) {
			return inputError("Default state base must use a canonical absolute path.")
		}
		c.directory = filepath.Join(parent, "latchlane")
	}
	if !filepath.IsAbs(c.directory) {
		return inputError("State directory must be absolute.")
	}
	var initial *initialConfig
	if _, err := os.Lstat(filepath.Join(c.directory, state.StateFilename)); errors.Is(err, fs.ErrNotExist) {
		if action != "init" {
			return inputError("Initialize state first.")
		}
		if tier == "" && c.interactive() {
			answer, err := c.prompt("Who will use this network? [1 solo (default), 2 family, 3 team, 4 company]: ")
			if err != nil {
				return inputError("Initialization canceled.")
			}
			tier = map[string]string{"": "solo", "1": "solo", "2": "family", "3": "team", "4": "company"}[answer]
			if tier == "" && state.ValidTier(answer) {
				tier = answer
			}
		}
		parsed, err := parseInitialOptions(tier, iac, cidr)
		if err != nil {
			return err
		}
		initial = &parsed
	}
	store, err := state.Open(c.directory)
	if err != nil {
		return err
	}
	defer func() {
		if store != nil {
			store.Close()
		}
	}()
	record, err := store.Load()
	if action == "init" {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		result, err := c.initialize(store, record, initial, tier, iac, cidr)
		if err != nil {
			return err
		}
		store.Close()
		store = nil
		return c.emit(result)
	}
	if err != nil {
		return err
	}
	if record.Tier != "solo" {
		return inputError(planned(record.Tier))
	}
	n := record.Network
	peerPath := filepath.Join(renderedDir, peersDir, name+peerConfigSuffix)
	var result publicResult
	switch action {
	case "peer list":
		result = describe(record, []string{})
	case "peer add":
		peer, err := n.Add(name)
		if err != nil {
			return err
		}
		if err = store.Save(record); err != nil {
			return err
		}
		result = view(peer)
	case "peer remove":
		// Validate existence before prompting, but do not retain a locked record
		// across human think-time. Retire below always uses a fresh locked read.
		selected, err := selectRetirement(n, name)
		if err != nil {
			return err
		}
		if !yes {
			if !c.interactive() {
				return inputError("Peer removal requires --yes in script mode.")
			}
			store.Close()
			store = nil
			record, n = nil, nil
			answer, err := c.prompt("Retire this peer? [y/N]: ")
			if err != nil || (answer != "y" && answer != "yes") {
				return inputError("Peer removal canceled.")
			}
			store, err = state.Open(c.directory)
			if err != nil {
				return err
			}
			record, err = store.Load()
			if err != nil {
				return err
			}
			fresh, selectionErr := selectRetirement(record.Network, name)
			if selectionErr != nil || !selected.confirms(fresh) {
				return inputError("Peer selection changed. Run peer remove again for fresh confirmation.")
			}
			n = record.Network
		}
		changed, err := n.Retire(name)
		if err != nil {
			return err
		}
		if changed {
			if err := store.Save(record); err != nil {
				return err
			}
		}
		if err := store.Remove(peerPath); err != nil {
			return publicError("Peer retirement is committed. Remove the protected peer export or retry cleanup, then deploy fresh hub config to revoke live access.")
		}
		reminder := "Deploy fresh hub config to revoke live access."
		result = retired{name, n.Revision, reminder}
	case "render hub":
		result, err = c.write(store, hubConfigPath, wgconfig.Hub(n), n.Revision)
	case "render peer", "peer qr":
		peer, found := n.FindPeer(name)
		if !found {
			return inputError("Unknown active peer.")
		}
		addr, err := wgconfig.Endpoint(endpoint)
		if err != nil {
			return inputError(err.Error())
		}
		if n.CIDR.Contains(addr.Addr()) {
			return inputError("Endpoint must be outside the overlay. Use the deployed hub endpoint.")
		}
		payload := wgconfig.Peer(n, peer, addr)
		if action == "render peer" {
			written, err := c.write(store, peerPath, payload, n.Revision)
			if err != nil {
				return err
			}
			result = written
			break
		}
		if output == "" {
			if !c.interactive() {
				return inputError("QR requires an interactive terminal or --output.")
			}
			store.Close()
			store = nil
			if err := qr.Display(payload); err != nil {
				if errors.Is(err, qr.ErrTerminalIO) {
					return err
				}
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
		if !safeQRPath(rel) {
			return inputError("QR output cannot consume reserved state or artifact paths.")
		}
		data, err := qr.PNG(payload)
		if err != nil {
			return err
		}
		if err = store.Write(rel, data, true); err != nil {
			if errors.Is(err, state.ErrPublicationPending) {
				return publicError("QR output may be retained, but directory durability is pending. Retry the same path to confirm durability; retain and privately verify any existing file, or explicitly remove it before re-exporting.")
			}
			if errors.Is(err, fs.ErrExist) {
				return publicError("QR output already exists and its directory is synced. It may describe a different peer or profile. Retain and privately verify it, or explicitly remove it before re-exporting.")
			}
			return err
		}
		result = notice("Delete " + output + " after scanning.")
	case "infra prepare":
		result, err = c.prepare(store, record, infra)
	default:
		return inputError(usage)
	}
	if err != nil {
		return err
	}
	store.Close()
	store = nil
	return c.emit(result)
}

func (c command) write(store *state.Store, name string, data []byte, revision uint64) (artifact, error) {
	if err := store.Write(name, data, false); err != nil {
		return artifact{}, err
	}
	return artifact{filepath.Join(store.Path, name), revision}, nil
}

type initialConfig struct {
	tier, iac string
	prefix    netip.Prefix
}

func parseInitialOptions(tier, iac, cidr string) (initialConfig, error) {
	if !state.ValidTier(tier) {
		return initialConfig{}, inputError("Specify --tier solo, family, team or company.")
	}
	if iac == "" {
		iac = "terraform"
	}
	if !state.ValidIaC(iac) {
		return initialConfig{}, inputError("Specify --iac terraform or pulumi.")
	}
	cfg := initialConfig{tier: tier, iac: iac}
	if tier == "solo" {
		if cidr == "" {
			cidr = overlay.Default
		}
		prefix, err := overlay.Parse(cidr)
		if err != nil {
			return initialConfig{}, inputError(err.Error())
		}
		cfg.prefix = prefix
	} else if cidr != "" {
		return initialConfig{}, inputError("Overlay configuration requires the solo tier.")
	}
	return cfg, nil
}

func (c command) initialize(store *state.Store, record *state.State, initial *initialConfig, tier, iac, cidr string) (publicResult, error) {
	if record != nil {
		if tier != "" && tier != record.Tier || iac != "" && iac != record.IaC ||
			cidr != "" && (record.Network == nil || cidr != record.Network.CIDR.String()) {
			return nil, inputError("Initialization conflicts with recorded state. Use a new state directory to configure a different network.")
		}
	} else {
		if err := store.CheckInitializationRoot(); err != nil {
			return nil, err
		}
		if initial == nil {
			parsed, err := parseInitialOptions(tier, iac, cidr)
			if err != nil {
				return nil, err
			}
			initial = &parsed
		}
		record = &state.State{Version: 1, Tier: initial.tier, IaC: initial.iac, Initialized: time.Now().UTC()}
		if initial.prefix.IsValid() {
			key, err := state.Generate()
			if err != nil {
				return nil, err
			}
			record.Network = &state.Network{CIDR: initial.prefix, Revision: 1, Hub: key}
		}
		if err := store.Save(record); err != nil {
			return nil, err
		}
	}
	if record.Network == nil {
		return recorded{"recorded_only", record.Tier, record.IaC, planned(record.Tier)}, nil
	}
	return describe(record, overlay.Warnings(record.Network.CIDR)), nil
}

// Confirmation retains only public identity and lease status across the prompt.
type retirementSelection struct {
	hub, peer state.PublicKey
	lease     state.Lease
	active    bool
}

func selectRetirement(n *state.Network, name string) (retirementSelection, error) {
	if n != nil {
		if p, ok := n.FindPeer(name); ok {
			return retirementSelection{n.Hub.Public, p.Key.Public, p.Lease, true}, nil
		}
		for _, lease := range n.Retired {
			if lease.Name == name {
				return retirementSelection{hub: n.Hub.Public, lease: lease}, nil
			}
		}
	}
	return retirementSelection{}, state.ErrUnknownPeer
}

func (s retirementSelection) confirms(fresh retirementSelection) bool {
	return s.hub == fresh.hub && s.lease == fresh.lease &&
		(!fresh.active || s.active && s.peer == fresh.peer)
}

// Validate raw environment bases before Join can erase their spelling.
func canonicalDefaultBase(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}

// Canonical artifacts must remain files, even before their producer first runs.
func safeQRPath(path string) bool {
	// Protect the same namespace on case-insensitive Darwin filesystems.
	path = state.ReservedName(filepath.ToSlash(path))
	parts := strings.Split(path, "/")
	for _, part := range parts {
		if strings.HasPrefix(part, state.StagingPrefix) {
			return false
		}
	}
	for _, file := range []string{state.StateFilename, state.LockFilename, hubConfigPath, inputsPath} {
		if path == file || strings.HasPrefix(path, file+"/") {
			return false
		}
	}
	if len(parts) >= 3 && parts[0] == renderedDir && parts[1] == peersDir && strings.HasSuffix(parts[2], peerConfigSuffix) && state.ValidName(strings.TrimSuffix(parts[2], peerConfigSuffix)) {
		return false
	}
	return path != renderedDir && path != renderedDir+"/"+peersDir && path != iacDir
}

func jsonAfterGlobalError(global *flag.FlagSet, args []string) bool {
	// Recover the command boundary without treating known option values as
	// commands or flags. An unknown option remains an error, never an alias.
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			return false
		}
		if strings.HasPrefix(arg, "-") {
			name, _, assigned := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
			if option := global.Lookup(name); option != nil && !assigned && len(args) > 0 {
				if boolean, ok := option.Value.(interface{ IsBoolFlag() bool }); !ok || !boolean.IsBoolFlag() {
					args = args[1:]
				}
			}
			continue
		}
		action := arg
		if arg == "peer" || arg == "render" || arg == "infra" {
			if len(args) == 0 {
				return false
			}
			action += " " + args[0]
			args = args[1:]
		}
		switch action {
		case "init", "peer add", "peer remove", "peer list", "render hub", "render peer", "infra prepare", "infra validate", "infra validate-inputs":
			flags := flag.NewFlagSet("recovery", flag.ContinueOnError)
			flags.Bool("json", false, "")
			var options commandOptions
			bindActionFlags(flags, action, &options)
			return jsonAfterArgumentError(flags, args)
		case "peer qr":
			return false
		}
	}
	return false
}

type commandOptions struct {
	tier, iac, cidr, endpoint, output, inputsFile string
	yes                                           bool
	infra                                         prepareFlags
}

func bindActionFlags(flags *flag.FlagSet, action string, o *commandOptions) bool {
	switch action {
	case "init":
		flags.StringVar(&o.tier, "tier", "", "solo, family, team or company")
		flags.StringVar(&o.iac, "iac", "", "terraform or pulumi")
		flags.StringVar(&o.cidr, "overlay-cidr", "", "private IPv4 overlay")
	case "peer remove":
		flags.BoolVar(&o.yes, "yes", false, "confirm retirement")
	case "render peer", "peer qr":
		flags.StringVar(&o.endpoint, "endpoint", "", "hub IPv4:51820")
	case "peer add", "peer list", "render hub":
	case "infra prepare":
		o.infra.bind(flags)
	case "infra validate-inputs":
		flags.StringVar(&o.inputsFile, "inputs", "", "absolute original public JSON input file")
	case "infra validate":
		flags.StringVar(&o.inputsFile, "inputs-file", "", "absolute public JSON input file")
	default:
		return false
	}
	if action == "peer qr" {
		flags.StringVar(&o.output, "output", "", "new absolute PNG path beneath state directory")
	}
	return true
}
