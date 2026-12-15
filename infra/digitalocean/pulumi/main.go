package main

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/operatorworks/latchlane/infra/digitalocean"
	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

func main() {
	pulumi.Run(func(ctx *pulumi.Context) error {
		path := os.Getenv("LATCHLANE_IAC_INPUTS")
		if !filepath.IsAbs(path) {
			return errors.New("LATCHLANE_IAC_INPUTS must be an absolute path")
		}
		inputs, err := hubinputs.ReadFile(path)
		if err != nil {
			return err
		}
		outputs, err := digitalocean.Deploy(ctx, inputs)
		if err != nil {
			return err
		}
		for name, v := range outputs {
			ctx.Export(name, v)
		}
		return nil
	})
}
