/**
 * ==============================================================================
 * Bounded Circular Queue (Ring Buffer) & Synchronization Primitives
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine E2: Multi-Threaded / Worker Log Processing Engine
 * Subject Mapping: Operating Systems (Process Synchronization & Producer-Consumer)
 * 
 * Handbook Specification:
 * - Fixed-size bounded memory buffer (Circular Queue / Ring Buffer)
 * - Head and Tail pointers with modulo arithmetic: (index + 1) % capacity
 * - O(1) enqueue and dequeue operations without shifting array memory
 * - Mutex lock & Condition Variable pattern for producer-consumer synchronization
 * ==============================================================================
 */

/**
 * Mutex lock implementation using Promise-based FIFO wait-queue.
 */
export class Mutex {
  private _locked: boolean = false;
  private _waiters: Array<() => void> = [];

  /**
   * Acquire the lock. If locked, waits in FIFO order until released.
   */
  async acquire(): Promise<void> {
    if (!this._locked) {
      this._locked = true;
      return;
    }
    return new Promise<void>((resolve) => {
      this._waiters.push(resolve);
    });
  }

  /**
   * Release the lock and wake up the next waiting task.
   */
  release(): void {
    if (this._waiters.length > 0) {
      const nextResolve = this._waiters.shift()!;
      nextResolve();
    } else {
      this._locked = false;
    }
  }

  /**
   * Helper to execute a critical section safely.
   */
  async withLock<T>(criticalSection: () => Promise<T> | T): Promise<T> {
    await this.acquire();
    try {
      return await criticalSection();
    } finally {
      this.release();
    }
  }

  get isLocked(): boolean {
    return this._locked;
  }
}

/**
 * Condition Variable implementation for thread/task synchronization.
 * Allows worker consumers and producers to sleep until signaled.
 */
export class ConditionVariable {
  private _waiters: Array<() => void> = [];

  /**
   * Waits until another task signals or broadcasts.
   */
  async wait(mutex?: Mutex): Promise<void> {
    if (mutex) {
      mutex.release();
    }
    await new Promise<void>((resolve) => {
      this._waiters.push(resolve);
    });
    if (mutex) {
      await mutex.acquire();
    }
  }

  /**
   * Wakes up a single waiting task (producer or consumer).
   */
  signal(): void {
    if (this._waiters.length > 0) {
      const wake = this._waiters.shift()!;
      wake();
    }
  }

  /**
   * Wakes up all waiting tasks.
   */
  broadcast(): void {
    while (this._waiters.length > 0) {
      const wake = this._waiters.shift()!;
      wake();
    }
  }

  get waitingCount(): number {
    return this._waiters.length;
  }
}

/**
 * Bounded Circular Queue (Ring Buffer) Data Structure.
 * Serves as the Waiting Area between E1 (Traffic Collector) and E2 (Log Processor).
 */
export class CircularQueue<T> {
  private buffer: Array<T | null>;
  private head: number = 0;   // Read pointer (Consumer)
  private tail: number = 0;   // Write pointer (Producer)
  private count: number = 0;  // Current number of items
  public readonly capacity: number; // Maximum bounded capacity

  // Synchronization primitives
  public readonly mutex: Mutex;
  public readonly notEmpty: ConditionVariable;
  public readonly notFull: ConditionVariable;

  // Telemetry metrics
  public totalEnqueued: number = 0;
  public totalDequeued: number = 0;
  public droppedCount: number = 0;

  constructor(capacity: number = 512) {
    if (capacity <= 0) {
      throw new Error(`CircularQueue capacity must be positive, got: ${capacity}`);
    }
    this.capacity = capacity;
    this.buffer = new Array<T | null>(capacity).fill(null);
    this.mutex = new Mutex();
    this.notEmpty = new ConditionVariable();
    this.notFull = new ConditionVariable();
  }

  /**
   * Checks if the circular queue is completely full.
   * O(1) time complexity.
   */
  isFull(): boolean {
    return this.count === this.capacity;
  }

  /**
   * Checks if the circular queue is empty.
   * O(1) time complexity.
   */
  isEmpty(): boolean {
    return this.count === 0;
  }

  /**
   * Returns current number of elements in the circular queue.
   */
  size(): number {
    return this.count;
  }

  /**
   * Non-blocking peek at the front element without removing it.
   */
  peek(): T | null {
    if (this.isEmpty()) return null;
    return this.buffer[this.head];
  }

  /**
   * Enqueues an item into the circular queue with ring pointer arithmetic.
   * Returns true on success, false if queue is full (or drops based on policy).
   */
  enqueueSync(item: T, dropIfFull: boolean = true): boolean {
    if (this.isFull()) {
      if (dropIfFull) {
        this.droppedCount++;
        return false;
      }
      throw new Error('CircularQueue overflow: queue is at maximum capacity');
    }

    this.buffer[this.tail] = item;
    this.tail = (this.tail + 1) % this.capacity; // Modulo circular advancement
    this.count++;
    this.totalEnqueued++;
    this.notEmpty.signal(); // Notify waiting worker consumer
    return true;
  }

  /**
   * Thread-safe asynchronous enqueue (Producer operation).
   */
  async enqueue(item: T, waitIfFull: boolean = false): Promise<boolean> {
    await this.mutex.acquire();
    try {
      while (this.isFull()) {
        if (!waitIfFull) {
          this.droppedCount++;
          return false;
        }
        await this.notFull.wait(this.mutex);
      }

      this.buffer[this.tail] = item;
      this.tail = (this.tail + 1) % this.capacity;
      this.count++;
      this.totalEnqueued++;
      this.notEmpty.signal();
      return true;
    } finally {
      this.mutex.release();
    }
  }

  /**
   * Dequeues an item from the circular queue with ring pointer arithmetic.
   * O(1) time complexity.
   */
  dequeueSync(): T | null {
    if (this.isEmpty()) {
      return null;
    }

    const item = this.buffer[this.head];
    this.buffer[this.head] = null; // Clean up reference for GC
    this.head = (this.head + 1) % this.capacity; // Modulo circular advancement
    this.count--;
    this.totalDequeued++;
    this.notFull.signal(); // Notify waiting producer
    return item;
  }

  /**
   * Thread-safe asynchronous dequeue (Consumer operation).
   */
  async dequeue(waitForItem: boolean = true): Promise<T | null> {
    await this.mutex.acquire();
    try {
      while (this.isEmpty()) {
        if (!waitForItem) {
          return null;
        }
        await this.notEmpty.wait(this.mutex);
      }

      const item = this.buffer[this.head];
      this.buffer[this.head] = null;
      this.head = (this.head + 1) % this.capacity;
      this.count--;
      this.totalDequeued++;
      this.notFull.signal();
      return item;
    } finally {
      this.mutex.release();
    }
  }

  /**
   * Telemetry snapshot of the circular queue buffer.
   */
  getStats() {
    return {
      capacity: this.capacity,
      size: this.count,
      head: this.head,
      tail: this.tail,
      is_full: this.isFull(),
      is_empty: this.isEmpty(),
      utilization_pct: Math.round((this.count / this.capacity) * 100),
      total_enqueued: this.totalEnqueued,
      total_dequeued: this.totalDequeued,
      dropped_events: this.droppedCount,
    };
  }

  /**
   * Clears the circular queue.
   */
  clear(): void {
    this.buffer.fill(null);
    this.head = 0;
    this.tail = 0;
    this.count = 0;
  }
}
