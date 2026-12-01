package main

import (
	"os"
	"strconv"

	"github.com/spf13/cobra"
)

// noInputEnv names the environment variable that, like --no-input, stops
// heist from prompting or opening the interactive app.
const noInputEnv = "HEIST_NO_INPUT"

// promptsAllowed reports whether cmd may prompt for input or open the
// interactive app: stdin and stdout are terminals, and output is meant for a
// person. Agents often run commands in a pseudo-terminal, which passes the
// terminal check, so they rely on --no-input, HEIST_NO_INPUT or CI.
func promptsAllowed(cmd *cobra.Command) bool {
	return isTerminal(cmd.InOrStdin()) && styledOutput(cmd)
}

// styledOutput reports whether cmd's output is styled and animated: stdout is
// a terminal, --json wasn't given, and none of --no-input, HEIST_NO_INPUT or
// CI is set. Otherwise commands print the plain text or JSON scripts rely on.
func styledOutput(cmd *cobra.Command) bool {
	return isTerminal(cmd.OutOrStdout()) &&
		!flagSet(cmd, "json") && !flagSet(cmd, "no-input") &&
		!envSet(noInputEnv) && !envSet("CI")
}

// flagSet reports whether cmd has the boolean flag name and it is true.
func flagSet(cmd *cobra.Command, name string) bool {
	f := cmd.Flag(name)
	return f != nil && f.Value.Type() == "bool" && f.Value.String() == "true"
}

// envSet reports whether the environment variable name is set to anything
// but an empty or false value, so CI=true and HEIST_NO_INPUT=1 both count.
func envSet(name string) bool {
	v := os.Getenv(name)
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err != nil || b
}
