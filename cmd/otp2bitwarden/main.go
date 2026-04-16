package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"otp2bitwarden/internal/bitwarden"
)

func main() {
	inputPath := flag.String("input", "import/otp.txt", "path to the input file containing one otpauth URI per line")
	outputPath := flag.String("output", "export/bitwarden.json", "path to write the Bitwarden JSON export; use - for stdout")
	flag.Parse()

	if err := run(*inputPath, *outputPath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(inputPath string, outputPath string) error {
	inputFile, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("open input file %q: %w", inputPath, err)
	}
	defer inputFile.Close()

	export, err := bitwarden.Convert(inputFile)
	if err != nil {
		return err
	}

	output := os.Stdout
	if outputPath != "-" {
		if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
			return fmt.Errorf("create output directory for %q: %w", outputPath, err)
		}

		file, err := os.Create(outputPath)
		if err != nil {
			return fmt.Errorf("create output file %q: %w", outputPath, err)
		}
		defer file.Close()

		output = file
	}

	if err := bitwarden.WriteJSON(output, export); err != nil {
		return err
	}

	return nil
}
