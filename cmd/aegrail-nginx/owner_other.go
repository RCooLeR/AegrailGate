//go:build !linux

package main

import (
	"errors"
	"os"
)

func lockOwner(string) (*os.File, error) {
	return nil, errors.New("serve requires Linux and a native Nginx installation")
}
