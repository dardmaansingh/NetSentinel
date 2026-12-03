/**
 * E2 Module: Bounded FIFO Circular Queue & Synchronization Primitives
 * Producer-Consumer waiting area with Mutex & Condition Variables.
 */

export class Mutex {
  private _locked: boolean = false;
  private _waiters: Array<() => void> = [];

  async acquire(): Promise<void> {
    if (!this._locked) {
      this._locked = true;
      return;
    }
    return new Promise<void>((resolve) => {
      this._waiters.push(resolve);
    });
  }

  release(): void {
    if (this._waiters.length > 0) {
      const next = this._waiters.shift()!;
      next();
    } else {
      this._locked = false;
    }
  }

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

export class ConditionVariable {
  private _waiters: Array<() => void> = [];

  async wait(mutex?: Mutex): Promise<void> {
    if (mutex) mutex.release();
    await new Promise<void>((resolve) => {
      this._waiters.push(resolve);
    });
    if (mutex) await mutex.acquire();
  }

  signal(): void {
    if (this._waiters.length > 0) {
      const wake = this._waiters.shift()!;
      wake();
    }
  }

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

export class CircularQueue<T> {
  private buffer: Array<T | null>;
  private head: number = 0;
  private tail: number = 0;
  private count: number = 0;
  public readonly capacity: number;

  public readonly mutex: Mutex;
  public readonly notEmpty: ConditionVariable;
  public readonly notFull: ConditionVariable;

  public totalEnqueued: number = 0;
  public totalDequeued: number = 0;
  public droppedCount: number = 0;

  constructor(capacity: number = 512) {
    if (capacity <= 0) throw new Error(`CircularQueue capacity must be positive, got: ${capacity}`);
    this.capacity = capacity;
    this.buffer = new Array<T | null>(capacity).fill(null);
    this.mutex = new Mutex();
    this.notEmpty = new ConditionVariable();
    this.notFull = new ConditionVariable();
  }

  isFull(): boolean { return this.count === this.capacity; }
  isEmpty(): boolean { return this.count === 0; }
  size(): number { return this.count; }
  peek(): T | null { return this.isEmpty() ? null : this.buffer[this.head]; }

  enqueueSync(item: T, dropIfFull: boolean = true): boolean {
    if (this.isFull()) {
      if (dropIfFull) {
        this.droppedCount++;
        return false;
      }
      throw new Error('CircularQueue overflow: queue is at maximum capacity');
    }
    this.buffer[this.tail] = item;
    this.tail = (this.tail + 1) % this.capacity;
    this.count++;
    this.totalEnqueued++;
    this.notEmpty.signal();
    return true;
  }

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

  dequeueSync(): T | null {
    if (this.isEmpty()) return null;
    const item = this.buffer[this.head];
    this.buffer[this.head] = null;
    this.head = (this.head + 1) % this.capacity;
    this.count--;
    this.totalDequeued++;
    this.notFull.signal();
    return item;
  }

  async dequeue(waitForItem: boolean = true): Promise<T | null> {
    await this.mutex.acquire();
    try {
      while (this.isEmpty()) {
        if (!waitForItem) return null;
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

  clear(): void {
    this.buffer.fill(null);
    this.head = 0;
    this.tail = 0;
    this.count = 0;
  }
}
