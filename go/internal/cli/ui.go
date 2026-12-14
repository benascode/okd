package cli

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

func (a *app) step(format string, args ...any) {
	fmt.Fprintf(a.out, "[*] "+format+"\n", args...)
}

func (a *app) ok(format string, args ...any) {
	fmt.Fprintf(a.out, "    [OK] "+format+"\n", args...)
}

func (a *app) info(format string, args ...any) {
	fmt.Fprintf(a.out, "    [-] "+format+"\n", args...)
}

func (a *app) warn(format string, args ...any) {
	fmt.Fprintf(a.errOut, "    [!] "+format+"\n", args...)
}

func interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// prompt asks for a value with a default (non-interactive: the default).
func (a *app) prompt(question, def string) string {
	if !interactive() {
		return def
	}
	if def != "" {
		fmt.Fprintf(a.errOut, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(a.errOut, "%s: ", question)
	}
	line, _ := a.reader().ReadString('\n')
	if v := strings.TrimSpace(line); v != "" {
		return v
	}
	return def
}

// secret reads a hidden value from env or the terminal.
func (a *app) secret(envKey, question string) (string, error) {
	if v := os.Getenv(envKey); v != "" {
		return v, nil
	}
	if !interactive() {
		return "", fmt.Errorf("%s is not set and no terminal to ask", envKey)
	}
	fmt.Fprintf(a.errOut, "%s: ", question)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(a.errOut)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s must not be empty", question)
	}
	return v, nil
}

// confirm asks a yes/no question; --yes answers yes.
func (a *app) confirm(question string) bool {
	if a.opts.yes {
		return true
	}
	if !interactive() {
		return false
	}
	fmt.Fprintf(a.errOut, "%s (yes/no): ", question)
	line, _ := a.reader().ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}

func (a *app) reader() *bufio.Reader {
	if a.stdin == nil {
		a.stdin = bufio.NewReader(a.in)
	}
	return a.stdin
}
