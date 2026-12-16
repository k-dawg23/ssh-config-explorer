package guarded

import "io"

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
	used      [len(resourceLimits)]int
	exhausted bool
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
	n, err := io.ReadFull(reader, buffer)
	b.used[InputBytes] += n
	return err
}
