package command

import (
	"strings"
	"testing"
)

func TestOutputByteCountIncludesDiscardedChunks(t *testing.T) {
	c := newOutputCollector(8)
	c.drain(strings.NewReader("1234567890"), false)
	c.drain(strings.NewReader("ABC"), true)
	bytes, omitted := c.stats()
	if bytes != 13 || !omitted {
		t.Errorf("actual=13 stats=%d omitted=%v", bytes, omitted)
	}
}
