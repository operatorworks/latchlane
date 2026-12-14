package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/operatorworks/latchlane/internal/overlay"
	"github.com/operatorworks/latchlane/internal/state"
)

type cidrs []string

func (c *cidrs) String() string         { return fmt.Sprint([]string(*c)) }
func (c *cidrs) Set(value string) error { *c = append(*c, value); return nil }

type prepareFlags struct {
	tool, keyFile string
	admin         cidrs
	inputs        hubinputs.Inputs
}

func (f *prepareFlags) bind(flags *flag.FlagSet) {
	f.inputs = hubinputs.Defaults()
	flags.StringVar(&f.tool, "iac", "", "recorded IaC backend")
	flags.StringVar(&f.inputs.Name, "name", "", "unique hub name")
	flags.StringVar(&f.inputs.Region, "region", f.inputs.Region, "NYC region")
	flags.StringVar(&f.inputs.Size, "size", f.inputs.Size, "Droplet size")
	flags.IntVar(&f.inputs.MaxMonthlyUSD, "max-monthly-usd", f.inputs.MaxMonthlyUSD, "monthly price ceiling")
	flags.StringVar(&f.inputs.AlertEmail, "alert-email", "", "optional alert email")
	flags.StringVar(&f.keyFile, "ssh-public-key-file", "", "OpenSSH Ed25519 public key path")
	flags.Var(&f.admin, "admin-cidr", "public IPv4 CIDR for SSH; repeat as needed")
}

type prepared struct {
	IaC      string   `json:"iac"`
	Filename string   `json:"filename"`
	Hub      string   `json:"hub_overlay_address"`
	Warnings []string `json:"warnings"`
}

func (c command) prepare(store *state.Store, record *state.State, flags prepareFlags) error {
	if flags.tool != record.IaC {
		return inputError("--iac must match initialized state.")
	}
	if flags.keyFile == "" {
		return inputError("Specify --ssh-public-key-file.")
	}
	info, err := os.Stat(flags.keyFile)
	if err != nil || !info.Mode().IsRegular() {
		return publicError("Unable to read SSH public key file.")
	}
	file, err := os.Open(flags.keyFile)
	if err != nil {
		return publicError("Unable to read SSH public key file.")
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, 8193))
	if err != nil || len(raw) > 8192 {
		return publicError("Unable to read SSH public key file.")
	}
	key, err := hubinputs.CanonicalKey(raw)
	if err != nil {
		return inputError(err.Error())
	}
	inputs := flags.inputs
	inputs.AdminCIDRs = []string(flags.admin)
	inputs.SSHPublicKey = key
	inputs.OverlayCIDR = record.Network.CIDR.String()
	prefix, err := inputs.Validate()
	if err != nil {
		return inputError(err.Error())
	}
	data, err := json.MarshalIndent(inputs, "", "  ")
	if err != nil {
		return err
	}
	name := filepath.Join("iac", "inputs.tfvars.json")
	if err := store.Write(name, append(data, '\n'), false); err != nil {
		return err
	}
	result := prepared{record.IaC, filepath.Join(store.Path, name), overlay.Hub(prefix).String(), overlay.Warnings(prefix)}
	return c.emit(result)
}

func (c command) validateInputs(path string) error {
	if !filepath.IsAbs(path) {
		return inputError("Inputs file must be absolute.")
	}
	file, err := os.Open(path)
	if err != nil {
		return publicError("Unable to read public IaC input file.")
	}
	defer func() { _ = file.Close() }()
	if _, err := hubinputs.Decode(file); err != nil {
		return inputError(err.Error())
	}
	return c.emit(map[string]bool{"valid": true})
}
