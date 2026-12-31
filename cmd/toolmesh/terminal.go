// Copyright 2026 Dunkel Cloud GmbH
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"
)

// terminal asks the person in front of it. Commands ask only for what their
// arguments leave open, and only where there is a terminal: a script gives
// everything as flags.
type terminal interface {
	// ask prints a question and returns the line typed as the answer,
	// without white space around it.
	ask(question string) (string, error)
	// askSecret is ask without showing what is typed, and returns it as it
	// is.
	askSecret(question string) (string, error)
}

// commandIO is what a command reads from and writes to.
type commandIO struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	// terminal is nil when nobody can be asked.
	terminal terminal
	// typed says that stdin is a terminal, also when nobody can be asked.
	typed bool
}

// processIO returns the streams of the process. The terminal is there when
// both the answers come from one and the questions go to one.
func processIO() commandIO {
	streams := commandIO{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, typed: term.IsTerminal(int(os.Stdin.Fd()))}
	if streams.typed && term.IsTerminal(int(os.Stderr.Fd())) {
		streams.terminal = console{in: os.Stdin, out: os.Stderr}
	}
	return streams
}

// console is the terminal of the process.
type console struct {
	in  *os.File
	out io.Writer
}

func (c console) ask(question string) (string, error) {
	if _, err := fmt.Fprint(c.out, question); err != nil {
		return "", err
	}
	line, err := readLine(c.in)
	return strings.TrimSpace(line), err
}

func (c console) askSecret(question string) (string, error) {
	if _, err := fmt.Fprint(c.out, question); err != nil {
		return "", err
	}
	fd := int(c.in.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	// Interrupted at the prompt, the process must not leave a terminal
	// behind that shows nothing of what is typed.
	interrupted, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer func() {
		signal.Stop(interrupted)
		close(done)
	}()
	go func() {
		select {
		case <-interrupted:
			_ = term.Restore(fd, state)
			_, _ = fmt.Fprintln(c.out)
			os.Exit(adminFailed)
		case <-done:
		}
	}()
	secret, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(c.out)
	return string(secret), err
}

// readLine reads up to the end of a line and nothing after it, which a later
// question reads.
func readLine(r io.Reader) (string, error) {
	var line []byte
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return string(line), nil
			}
			line = append(line, one[0])
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return string(line), nil
		}
		if err != nil {
			return "", err
		}
	}
}
