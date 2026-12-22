package main

import (
	"errors"
	"fmt"
	"time"
)

// Splitting wire requests must not change the persistent batch shape. Partial
// ranges go straight into the spool; only a completely received logical batch
// is checkpointed. After a crash, incomplete logical batches are fetched again.
func (c *resumeCache) batchBounds(batch int) (int, int, error) {
	if batch < 0 || batch >= c.meta.BatchCount || c.meta.BatchSize > 32 {
		return 0, 0, errors.New("invalid logical batch")
	}
	from := batch * c.meta.BatchSize
	return from, min(c.meta.BatchSize, c.meta.ChunkCount-from), nil
}

func chunkMask(count int) uint32 { return ^uint32(0) >> (32 - count) }

func (c *resumeCache) nextBatchPart(batch, limit int) (from, count int, complete bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	start, total, err := c.batchBounds(batch)
	if err != nil || limit < 1 {
		return 0, 0, false, errors.New("invalid batch request")
	}
	if c.completedLocked(batch) {
		return 0, 0, true, nil
	}
	mask := c.partial[batch]
	first := 0
	for first < total && mask&(1<<first) != 0 {
		first++
	}
	if first == total {
		return 0, 0, true, nil
	}
	for first+count < total && count < limit && mask&(1<<(first+count)) == 0 {
		count++
	}
	return start + first, count, false, nil
}

func (c *resumeCache) saveBatchPart(batch, from, count int, data string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	start, total, err := c.batchBounds(batch)
	if err != nil || count < 1 || from < start || from >= start+total || count > start+total-from {
		return errors.New("partial write outside logical batch")
	}
	if c.spool == nil {
		return errors.New("resume spool is not open")
	}
	want, err := c.expectedBatchLength(batch, from, count)
	if err != nil {
		return err
	}
	if len(data) != want {
		return fmt.Errorf("batch %d part length %d, want %d", batch, len(data), want)
	}
	if c.completedLocked(batch) {
		return nil
	}
	if err := writeAtAll(c.spool, []byte(data), int64(from)*codecTXTChunkSize); err != nil {
		return err
	}
	c.partial[batch] |= chunkMask(count) << (from - start)
	if c.partial[batch] == chunkMask(total) {
		c.bitmap[batch/8] |= 1 << uint(batch%8)
		c.dirtyBatches++
		if c.dirtyBatches >= 256 || time.Since(c.lastCheckpoint) >= 2*time.Second {
			return c.checkpointLocked()
		}
	}
	return nil
}
