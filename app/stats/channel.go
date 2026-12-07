package stats

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/errors"
)

// MaxPendingDeliveries bounds how many messages a non-blocking channel may keep
// parked waiting for room in a subscriber buffer. Without a bound, a consumer
// that stops reading turns every Publish into a goroutine, so a slow subscriber
// costs memory and eventually the process. Past this many, messages are dropped
// and the drop is logged at debug level.
const MaxPendingDeliveries = 64

// ChannelImpl is an implementation of stats.Channel.
type ChannelImpl struct {
	channel     chan channelMessage
	subscribers []chan interface{}

	// pending counts the parked deliveries, deliveries is what Close waits on
	// before it closes the subscriber channels they write to.
	pending    atomic.Int64
	deliveries sync.WaitGroup

	// Synchronization components
	access sync.RWMutex
	closed chan struct{}

	// Channel options
	blocking   bool // Set blocking state if channel buffer reaches limit
	bufferSize int  // Set to 0 as no buffering
	subsLimit  int  // Set to 0 as no subscriber limit
}

// NewChannel creates an instance of Statistics Channel.
func NewChannel(config *ChannelConfig) *ChannelImpl {
	return &ChannelImpl{
		channel:    make(chan channelMessage, config.BufferSize),
		subsLimit:  int(config.SubscriberLimit),
		bufferSize: int(config.BufferSize),
		blocking:   config.Blocking,
	}
}

// Subscribers implements stats.Channel.
func (c *ChannelImpl) Subscribers() []chan interface{} {
	c.access.RLock()
	defer c.access.RUnlock()
	return c.subscribers
}

// Subscribe implements stats.Channel.
func (c *ChannelImpl) Subscribe() (chan interface{}, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.subsLimit > 0 && len(c.subscribers) >= c.subsLimit {
		return nil, errors.New("Number of subscribers has reached limit")
	}
	subscriber := make(chan interface{}, c.bufferSize)
	c.subscribers = append(c.subscribers, subscriber)
	return subscriber, nil
}

// Unsubscribe implements stats.Channel.
func (c *ChannelImpl) Unsubscribe(subscriber chan interface{}) error {
	c.access.Lock()
	defer c.access.Unlock()
	for i, s := range c.subscribers {
		if s == subscriber {
			// Copy to new memory block to prevent modifying original data
			subscribers := make([]chan interface{}, len(c.subscribers)-1)
			copy(subscribers[:i], c.subscribers[:i])
			copy(subscribers[i:], c.subscribers[i+1:])
			c.subscribers = subscribers
		}
	}
	return nil
}

// Publish implements stats.Channel.
//
// Delivery policy: a blocking channel waits for room, giving up only when the
// caller's context ends. A non-blocking channel never waits and never grows
// without a bound: the message is handed to a pool of at most
// MaxPendingDeliveries parked deliveries, and past that it is dropped with a
// debug log line. Either way the message is abandoned when the channel closes.
func (c *ChannelImpl) Publish(ctx context.Context, msg interface{}) {
	c.access.RLock()
	done, blocking := c.closed, c.blocking
	select { // Early exit if channel closed
	case <-done:
		c.access.RUnlock()
		return
	default:
	}

	message := channelMessage{context: ctx, message: msg}
	if blocking {
		c.access.RUnlock()
		message.publish(c.channel, done)
		return
	}

	select {
	case c.channel <- message:
		c.access.RUnlock()
		return
	default:
	}

	// The buffer is full: park the message instead of blocking the publisher or
	// growing one goroutine per message. The lock is held so that Close cannot
	// start waiting for parked deliveries in the middle of adding one.
	c.parkDelivery(ctx, done, func(done <-chan struct{}) {
		message.publish(c.channel, done)
	})
	c.access.RUnlock()
}

// Running returns whether the channel is running.
func (c *ChannelImpl) Running() bool {
	select {
	case <-c.closed: // Channel closed
	default: // Channel running or not initialized
		if c.closed != nil { // Channel initialized
			return true
		}
	}
	return false
}

// Start implements common.Runnable.
func (c *ChannelImpl) Start() error {
	c.access.Lock()
	if c.Running() {
		c.access.Unlock()
		return nil
	}
	c.closed = make(chan struct{}) // Reset close signal
	closed := c.closed
	c.access.Unlock()

	// The loop runs without the lock: it takes it again to read the subscriber
	// list, and holding it here would deadlock as soon as the first message
	// arrives before Start returns.
	go c.run(closed)
	return nil
}

// run moves published messages to the subscribers until the channel is closed.
func (c *ChannelImpl) run(closed chan struct{}) {
	for {
		select {
		case message := <-c.channel: // Published message received
			for _, subscriber := range c.Subscribers() { // Concurrency-safe subscribers retrievement
				c.broadcast(message, subscriber, closed)
			}
		case <-closed: // Channel closed
			c.shutdownSubscribers()
			return
		}
	}
}

// shutdownSubscribers waits for the parked deliveries to give up, removes every
// subscriber and closes the channels they were reading from.
//
// The wait is what makes closing safe: a parked delivery either hands its
// message over or sees the close signal, and only afterwards are the subscriber
// channels closed. Closing them with a delivery still in flight would panic on
// the send.
func (c *ChannelImpl) shutdownSubscribers() {
	c.access.Lock()
	defer c.access.Unlock()

	// No Add can run while the write lock is held, so waiting here cannot race
	// with a delivery being started.
	c.deliveries.Wait()
	subscribers := c.subscribers
	c.subscribers = nil
	for _, subscriber := range subscribers {
		close(subscriber)
	}
}

// Close implements common.Closable.
func (c *ChannelImpl) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.Running() {
		close(c.closed) // Send closed signal
	}
	return nil
}

// parkDelivery starts a background delivery unless the pool is full, in which
// case the message is dropped and the drop logged. The caller must hold the read
// lock so that the delivery is registered before Close can wait for it.
func (c *ChannelImpl) parkDelivery(ctx context.Context, done <-chan struct{}, deliver func(done <-chan struct{})) {
	for {
		pending := c.pending.Load()
		if pending >= MaxPendingDeliveries {
			errors.LogDebug(ctx, "dropped a message on a full stats channel: ",
				MaxPendingDeliveries, " deliveries are already waiting for room")
			return
		}
		if c.pending.CompareAndSwap(pending, pending+1) {
			break
		}
	}

	c.deliveries.Go(func() {
		defer c.pending.Add(-1)
		deliver(done)
	})
}

// broadcast hands the message to one subscriber. In a blocking channel it waits
// for room; in a non-blocking one a full buffer defers the message to the parked
// pool instead of holding up the loop that serves the other subscribers.
func (c *ChannelImpl) broadcast(message channelMessage, subscriber chan interface{}, done <-chan struct{}) {
	if c.blocking {
		select {
		case subscriber <- message.message:
		case <-message.context.Done():
		case <-done:
		}
		return
	}

	select {
	case subscriber <- message.message:
		return
	default:
	}

	c.access.RLock()
	c.parkDelivery(message.context, done, func(done <-chan struct{}) {
		select {
		case subscriber <- message.message:
		case <-message.context.Done():
		case <-done:
		}
	})
	c.access.RUnlock()
}

// channelMessage is the published message with guaranteed delivery.
// message is discarded only when the context is early cancelled, or when the
// channel itself is closed.
type channelMessage struct {
	context context.Context
	message interface{}
}

// publish hands the message to publisher, giving up when the caller's context
// ends or the channel closes.
func (c channelMessage) publish(publisher chan channelMessage, done <-chan struct{}) {
	select {
	case publisher <- c:
	case <-c.context.Done():
	case <-done:
	}
}
