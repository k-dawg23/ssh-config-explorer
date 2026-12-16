package guarded

import (
	"errors"
	"io"
)

const MaxInputBytes = 10 << 20
const MaxFileAttempts = 256

var resourceLimits = [...]int{
	FileAttempts:         MaxFileAttempts,
	InputBytes:           MaxInputBytes,
	DiscoveryDirectories: MaxDiscoveryDirectories,
	DiscoveryEntries:     MaxDiscoveryEntries,
}

// One budget belongs to one Discovery (load or refresh). Its I/O accounting
// is serialised by the session lock.
type loadBudget struct {
	used       [len(resourceLimits)]int
	directives int
	exhausted  bool
	refresh    bool
}

func (b *loadBudget) remaining(resource Resource) int {
	return resourceLimits[resource] - b.used[resource]
}

func (b *loadBudget) reserve(resource Resource, accounting Accounting) bool {
	if b.exhausted || b.remaining(resource) == 0 || accounting == nil || !accounting.Reserve(resource, 1) {
		b.exhausted = true
		return false
	}
	b.used[resource]++
	return true
}

func (b *loadBudget) read(reader io.Reader, buffer []byte) error {
	if b.exhausted || len(buffer) > b.remaining(InputBytes) {
		b.exhausted = true
		return &AccessError{Status: BudgetExhausted}
	}
	// io.ReadFull drops errors that arrive with the last requested bytes.
	// Admission must preserve those errors and charge only bytes received.
	for len(buffer) > 0 {
		n, err := reader.Read(buffer)
		if n < 0 || n > len(buffer) {
			return errors.Join(ErrDenied, err)
		}
		b.used[InputBytes] += n
		buffer = buffer[n:]
		if err == io.EOF && len(buffer) > 0 {
			return io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}
