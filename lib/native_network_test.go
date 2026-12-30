package main

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestDelegatedConnReadSurvivesIdleNativeTimeouts(t *testing.T) {
	calls := 0
	conn := &DelegatedConn{readNative: func(_, timeoutMs int) (readResultStruct, error) {
		if want := int(nativeReadPoll.Milliseconds()); timeoutMs != want {
			t.Fatalf("native timeout = %dms, want %dms", timeoutMs, want)
		}
		if calls++; calls < 3 {
			return readResultStruct{err: nativeReadTimedOut}, nil
		}
		return readResultStruct{data: []byte("late")}, nil
	}}
	buf := make([]byte, 2)
	for _, want := range []string{"la", "te"} {
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("Read = %q, %v, want %q", buf[:n], err, want)
		}
	}
	if calls != 3 {
		t.Fatalf("native reads = %d, want 3", calls)
	}
}

func TestDelegatedConnReadHonorsDeadline(t *testing.T) {
	conn := &DelegatedConn{readNative: func(_, timeoutMs int) (readResultStruct, error) {
		time.Sleep(time.Duration(timeoutMs) * time.Millisecond)
		return readResultStruct{err: nativeReadTimedOut}, nil
	}}
	if err := conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err := conn.Read(make([]byte, 1))
	// The TCP capture loop retries only errors that are net.Error timeouts.
	if netErr, ok := errors.AsType[net.Error](err); !ok || !netErr.Timeout() {
		t.Fatalf("Read error = %v, want a net.Error timeout", err)
	}
	if elapsed := time.Since(started); elapsed < 20*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("Read returned after %s", elapsed)
	}
}

func TestDelegatedConnReadDoesNotRetryLostCallback(t *testing.T) {
	calls := 0
	conn := &DelegatedConn{readNative: func(int, int) (readResultStruct, error) {
		calls++
		return readResultStruct{}, ErrNativeNetworkTimeout
	}}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, ErrNativeNetworkTimeout) || calls != 1 {
		t.Fatalf("Read = %v after %d native reads", err, calls)
	}
}
