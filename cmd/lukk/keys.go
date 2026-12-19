package main

import (
	"os"

	"github.com/stsepelin/lukk-go/internal/settings"
)

func signingKey(algorithm string) (any, error) {
	return settings.SigningKey(algorithm, os.LookupEnv)
}
