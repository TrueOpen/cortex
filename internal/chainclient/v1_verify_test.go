package chainclient

import (
	"errors"
	"fmt"
	"testing"
)

func TestUnknownQueryPathIsRecognised(t *testing.T) {
	err := fmt.Errorf("Keeper /task.v1.Query/TaskBillingAttestation ABCI query failed (codespace \"sdk\" code 6): unknown query path: unknown request")
	if !IsUnknownQueryPath(err) {
		t.Fatal("the package B node's answer must read as an unknown query path")
	}
	if IsUnknownQueryPath(errors.New("connection refused")) || IsUnknownQueryPath(nil) {
		t.Fatal("other errors are not")
	}
}
