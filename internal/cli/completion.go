package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"snake/internal/config"
	"snake/internal/store"
)

// openForCompletion opens the store only if it already exists, so pressing
// Tab never creates ~/.snake on a machine that doesn't use snake yet.
func openForCompletion() *store.Store {
	home, err := config.Home()
	if err != nil {
		return nil
	}
	path := filepath.Join(home, "db.sqlite")
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	st, err := store.Open(path)
	if err != nil {
		return nil
	}
	return st
}

// completeKeys completes the first argument with key[@db] names. Key names
// are stored unencrypted, so no identity or unlock is needed.
func completeKeys(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	st := openForCompletion()
	if st == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer st.Close()
	db := ""
	if f := cmd.Flags().Lookup("db"); f != nil {
		db = strings.TrimSpace(f.Value.String())
	}
	records, err := st.ListSecrets(db)
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}
	var out []string
	for _, rec := range records {
		name := store.FormatKey(rec.Namespace, rec.Key)
		if db != "" {
			name = rec.Key // --db takes the key literally
		}
		if strings.HasPrefix(name, toComplete) {
			out = append(out, name)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

// completeDBs completes the first argument with @db names.
func completeDBs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	st := openForCompletion()
	if st == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer st.Close()
	namespaces, err := st.ListNamespaces()
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}
	var out []string
	for _, ns := range namespaces {
		if name := "@" + ns; strings.HasPrefix(name, toComplete) {
			out = append(out, name)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

// completeDBFlag completes --db values with plain db names.
func completeDBFlag(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	names, dir := completeDBs(cmd, nil, "@"+toComplete)
	for i := range names {
		names[i] = strings.TrimPrefix(names[i], "@")
	}
	return names, dir
}

// addCompletions wires key/db completion into commands by name.
func addCompletions(root *cobra.Command) {
	for _, c := range root.Commands() {
		switch c.Name() {
		case "get", "set", "delete", "history", "restore":
			c.ValidArgsFunction = completeKeys
			_ = c.RegisterFlagCompletionFunc("db", completeDBFlag)
		case "list":
			c.ValidArgsFunction = completeDBs
		}
	}
}
