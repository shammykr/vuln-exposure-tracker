package main

import (
	"errors"
	"fmt"

	"github.com/shammykr/vuln-exposure-tracker/internal/osv"
	"github.com/shammykr/vuln-exposure-tracker/internal/store"
)

func cmdImportAdvisory(st *store.Store, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vxt import advisory FILE [FILE...]")
	}
	for _, path := range args {
		advs, err := osv.ParseFile(path)
		if err != nil {
			return err
		}
		for _, a := range advs {
			if err := st.ImportAdvisory(a); err != nil {
				return fmt.Errorf("%s: %w", a.ID, err)
			}
			fmt.Printf("imported %s (%d affected packages) %v\n", a.ID, len(a.Affected), a.Aliases)
		}
	}
	return nil
}
