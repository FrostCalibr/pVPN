package vpn

import (
	"errors"
	"sync"
	"testing"
)

func TestConnection_CallbacksRaceFree(t *testing.T) {
	c := NewConnection(nil, nil)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				c.OnStateChange(func(State) {})
				c.OnLog(func(string) {})
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				c.setState(StateConnecting)
				c.emitLog("probe")
				c.setError(errors.New("err"))
			}
		}()
	}
	wg.Wait()
}
