package imgvid

// localIOError is a failure of this node's own (its disk, its signer), which
// says nothing about the sources: never retried, never a vote.
type localIOError struct{ err error }

func (e *localIOError) Error() string { return "local LoRA directory: " + e.err.Error() }
func (e *localIOError) Unwrap() error { return e.err }
