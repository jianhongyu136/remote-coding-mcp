package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestCLIConsentNotice(t *testing.T) {
	var terminal, logs bytes.Buffer
	var opened int
	open := func() (io.WriteCloser, error) {
		opened++
		return nopWriteCloser{&terminal}, nil
	}
	showLocalConsent(&logs, "", open)
	if opened != 0 || logs.Len() != 0 {
		t.Fatal("unexpected prompt without a consent code")
	}
	showLocalConsent(&logs, "sample-code", open)
	if !strings.Contains(terminal.String(), "sample-code") || logs.Len() != 0 {
		t.Fatal("the approval code should only appear in the controlling terminal")
	}
	showLocalConsent(&logs, "sample-code", func() (io.WriteCloser, error) {
		return nil, errors.New("no console")
	})
	if !strings.Contains(logs.String(), "--bearer-token-ref") || strings.Contains(logs.String(), "sample-code") {
		t.Fatalf("unexpected headless guidance: %q", logs.String())
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }
