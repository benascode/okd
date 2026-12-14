package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/benascode/okd/go/internal/tools"
)

func (a *app) toolsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "Pinned CI toolchain",
	}
	var dev bool
	var dir string
	install := &cobra.Command{
		Use:   "install",
		Short: "Install OpenTofu and the Ansible venv (--dev: plus lint tools)",
		Long: `Installs the pinned, checksum-verified toolchain into --dir (default
$TOOLS_DIR or .tools in the repository) and prints the directories to add
to PATH, one per line:

  okdctl tools install --dev >> "$GITHUB_PATH"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			root, err := a.repoRoot()
			if err != nil {
				return err
			}
			if dir == "" {
				dir = envOr("TOOLS_DIR", filepath.Join(root, ".tools"))
			}
			paths, err := tools.Install(cmd.Context(), tools.Options{
				Dir: dir, RepoRoot: root, Dev: dev, Log: os.Stderr,
			})
			if err != nil {
				return err
			}
			for _, p := range paths {
				fmt.Fprintln(a.out, p)
			}
			return nil
		},
	}
	install.Flags().BoolVar(&dev, "dev", false, "also install lint tools (tflint, golangci-lint, ansible-lint, yamllint)")
	install.Flags().StringVar(&dir, "dir", "", "tools directory")
	cmd.AddCommand(install)
	return cmd
}
