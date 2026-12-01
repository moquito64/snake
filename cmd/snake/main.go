package main

import (
	"errors"
	"fmt"
	"os"

	"snake/internal/cli"
)

func main() {
	if err := cli.NewRootCmd().Execute(); err != nil {
		// `snake run` passes the child's exit code through silently.
		var exit *cli.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.Code)
		}
		fmt.Fprintln(os.Stderr, "snake: "+err.Error())
		os.Exit(1)
	}
}
