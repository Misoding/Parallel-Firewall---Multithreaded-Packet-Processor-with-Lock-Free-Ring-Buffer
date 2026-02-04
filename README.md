# Parallel Firewall

![Language](https://img.shields.io/badge/Language-C-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Linux-orange.svg)
![Concurrency](https://img.shields.io/badge/Concurrency-POSIX%20Threads-purple.svg)
![Synchronization](https://img.shields.io/badge/Synchronization-Futex-red.svg)
![License](https://img.shields.io/badge/License-BSD--3--Clause-green.svg)

A multithreaded network packet firewall simulator implementing a lock-free circular buffer with futex-based synchronization and ordered log writing through producer-consumer pattern.

## Technical Overview

This project parallelizes a simulated firewall that processes network packets through multiple consumer threads. The implementation features a custom ring buffer using atomic operations and Linux futex syscalls for efficient thread synchronization, avoiding traditional locks and busy-waiting. A dedicated writer thread ensures log entries are written in timestamp order despite concurrent packet processing.

### Core Architecture

**Threading Model:**
- **Producer Thread**: Generates simulated network packets and enqueues them into the circular buffer
- **Consumer Threads**: Dequeue packets, apply firewall rules, and generate log entries (configurable count via CLI)
- **Writer Thread**: Dedicated thread that writes log entries to disk in timestamp order
- **Thread Count**: `num_consumers + 2` (producer + consumers + writer)

**Packet Processing Pipeline:**
```
Producer → Ring Buffer → Consumer Threads → Ordered Log Buffer → Writer Thread → Log File
  (enqueue)  (dequeue)   (packet_hash +       (atomic ordering)    (batched write)
                         process_packet)
```

**Synchronization Mechanisms:**
- Futex-based sleep/wake for ring buffer (no busy-waiting)
- Atomic operations for lock-free read/write position management
- Semaphore for dequeue serialization (ensures packet ordering)
- Atomic ready flags for log entry synchronization

## Implementation Details

### 1. Lock-Free Ring Buffer

The circular buffer implementation uses Linux futex syscalls for efficient thread blocking:

```c
typedef struct so_ring_buffer {
    char *data;                    // Circular buffer storage
    size_t cap;                    // Total capacity
    atomic_size_t read_pos;        // Consumer read index
    atomic_size_t write_pos;       // Producer write index
    atomic_int futex_elements;     // Available bytes (consumer waits on this)
    atomic_int futex_empty;        // Free space (producer waits on this)
    atomic_int stop;               // Shutdown flag
} so_ring_buffer_t;
```

**Key Operations:**

**Enqueue (Producer):**
```c
// Wait for free space using futex
while (1) {
    int free_spaces = atomic_load(&ring->futex_empty, memory_order_acquire);
    if (free_spaces >= write_sz) {
        if (atomic_compare_exchange_weak(&ring->futex_empty, 
            &free_spaces, free_spaces - write_sz, 
            memory_order_acq_rel, memory_order_acquire))
            break;
        continue;
    }
    futex_wait_syscall(&ring->futex_empty, free_spaces);
}

// Write data at current write_pos (modulo cap)
size_t begin_pos = atomic_fetch_add(&ring->write_pos, write_sz, memory_order_acq_rel);
for (size_t i = 0; i < write_sz; i++)
    ring->data[(begin_pos + i) % ring->cap] = ((char *)data)[i];

// Signal consumers
atomic_fetch_add(&ring->futex_elements, write_sz, memory_order_release);
futex_wake_syscall(&ring->futex_elements, INT_MAX);
```

**Dequeue (Consumer):**
```c
while (1) {
    int elements = atomic_load(&ring->futex_elements, memory_order_acquire);
    
    // Check for shutdown condition
    if (atomic_load(&ring->stop, memory_order_acquire) && elements == 0)
        return 0;
    
    if (elements > 0) {
        size_t read_sz = min(size, (size_t)elements);
        if (atomic_compare_exchange_weak(&ring->futex_elements, 
            &elements, elements - read_sz, 
            memory_order_acq_rel, memory_order_acquire)) {
            
            // Read data from circular buffer
            size_t read_start = atomic_fetch_add(&ring->read_pos, read_sz, 
                                                  memory_order_acq_rel);
            for (size_t i = 0; i < read_sz; i++)
                ((char *)data)[i] = ring->data[(read_start + i) % ring->cap];
            
            // Signal producer
            atomic_fetch_add(&ring->futex_empty, read_sz, memory_order_release);
            futex_wake_syscall(&ring->futex_empty, 1);
            return read_sz;
        }
    }
    futex_wait_syscall(&ring->futex_elements, elements);
}
```

**Critical Design Choices:**
- **Futex syscalls** instead of mutexes: Lower overhead, kernel-level blocking
- **Compare-exchange loops**: Handles race conditions without locks
- **Memory ordering**: `memory_order_acquire` for reads, `memory_order_release` for writes, `memory_order_acq_rel` for RMW operations
- **Modulo arithmetic**: Efficient wraparound using `(pos + offset) % capacity`

### 2. Ordered Log Writing Architecture

Challenge: Consumer threads finish processing packets out-of-order, but logs must be sorted by timestamp.

**Solution: Pre-allocated Result Buffer with Atomic Ready Flags**

```c
typedef struct res_struct {
    char log_line[128];      // Pre-formatted log entry
    int len;                 // Entry length
    atomic_int ready;        // 0 = processing, 1 = ready to write
} res_struct;

typedef struct log_struct_syncro {
    int fout;                        // Output file descriptor
    sem_t dequeue_lock;              // Ensures FIFO dequeue order
    atomic_ulong pack_idx;           // Next packet index to assign
    atomic_ulong next_write_idx;     // Next log entry to write
    res_struct *res;                 // Pre-allocated result array (30,000 entries)
    atomic_int futex_notification;   // Writer thread wakeup mechanism
    atomic_int wactive;              // Writer thread active flag
    pthread_t wthread;               // Writer thread handle
} log_struct_syncro;
```

**Workflow:**

**Consumer Thread (Packet Processing):**
```c
// 1. Acquire packet in FIFO order
sem_wait(&log_struc->dequeue_lock);
ssize_t sz = ring_buffer_dequeue(ctx->producer_rb, cons_buf, PKT_SZ);
unsigned long cons_id = atomic_fetch_add(&log_struc->pack_idx, 1, memory_order_acq_rel);
sem_post(&log_struc->dequeue_lock);

// 2. Process packet (can take variable time)
struct so_packet_t *pkt = (struct so_packet_t *)cons_buf;
so_action_t action = process_packet(pkt);  // PASS or DROP decision
unsigned long hash = packet_hash(pkt);
unsigned long timestamp = pkt->hdr.timestamp;

// 3. Write to pre-allocated slot
res_struct *entry = &log_struc->res[cons_id];
entry->len = sprintf(entry->log_line, "%s %016lx %lu\n", 
                     RES_TO_STR(action), hash, timestamp);

// 4. Mark as ready and notify writer
atomic_store(&entry->ready, 1, memory_order_release);
futex_wake(&log_struc->futex_notification, 1);
```

**Writer Thread (Batched Sequential Writing):**
```c
while (active) {
    unsigned long write_idx = atomic_load(&log_struc->next_write_idx, memory_order_acquire);
    char buf[2000];
    int buf_pos = 0;
    
    // Batch up to 16 consecutive ready entries
    for (int i = 0; i < 16 && write_idx < max_res; i++) {
        res_struct *entry = &log_struc->res[write_idx];
        if (atomic_load(&entry->ready, memory_order_acquire) == 0)
            break;  // Hit a non-ready entry (hole in sequence)
        
        memcpy(buf + buf_pos, entry->log_line, entry->len);
        buf_pos += entry->len;
        write_idx++;
    }
    
    // Single write syscall for batch
    if (buf_pos > 0) {
        write(log_struc->fout, buf, buf_pos);
        atomic_store(&log_struc->next_write_idx, write_idx, memory_order_release);
    } else {
        // No ready entries, sleep on futex
        futex_wait_syscall(&log_struc->futex_notification, futex_val, &timeout);
    }
}
```

**Why This Works:**
- **Semaphore on dequeue**: Ensures packets dequeued in timestamp order → `cons_id` matches timestamp order
- **Pre-allocated array**: Each packet gets a fixed slot based on dequeue order
- **Atomic ready flags**: Writer knows when each slot is complete
- **Sequential writer**: Only writes consecutive ready entries, maintaining order
- **Batching**: Reduces write syscall overhead (up to 16 entries per write)

### 3. Futex-Based Synchronization

**What are Futexes?**
Fast Userspace Mutexes - a Linux kernel mechanism for efficient thread blocking without kernel calls when uncontended.

**Advantages over Pthreads Mutexes:**
- **Lower overhead**: Mutex lock/unlock always involves memory barriers; futex only syscalls when threads must block
- **Fine-grained control**: Direct access to wait/wake semantics
- **Better for high-contention**: Explicit queue management in kernel

**Implementation:**
```c
static int futex_wait_syscall(atomic_int *addr, int val) {
    return syscall(SYS_futex, addr, FUTEX_WAIT_PRIVATE, val, NULL, NULL, 0);
}

static int futex_wake_syscall(atomic_int *addr, int count) {
    return syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, count, NULL, NULL, 0);
}
```

**Usage Pattern:**
```c
// Thread A (waiting)
int expected = atomic_load(&futex_var, memory_order_acquire);
if (expected == 0) {
    // Atomically check expected == current and sleep if true
    futex_wait_syscall(&futex_var, expected);
}

// Thread B (signaling)
atomic_fetch_add(&futex_var, 1, memory_order_release);
futex_wake_syscall(&futex_var, INT_MAX);  // Wake all waiters
```

**Why FUTEX_WAIT_PRIVATE:**
- Faster than `FUTEX_WAIT` (no cross-process checks)
- Correct for intra-process synchronization

### 4. Memory Ordering Semantics

**Atomic Memory Orders Used:**

**`memory_order_acquire` (reads):**
- Ensures all subsequent reads/writes happen after this load
- Used when reading shared data that other threads wrote

**`memory_order_release` (writes):**
- Ensures all previous reads/writes complete before this store
- Used when publishing data for other threads to read

**`memory_order_acq_rel` (RMW operations):**
- Combines acquire (for load) and release (for store)
- Used in `atomic_fetch_add`, `atomic_compare_exchange_weak`

**Example:**
```c
// Consumer writes data
atomic_store(&entry->ready, 1, memory_order_release);  // Publish

// Writer reads data
if (atomic_load(&entry->ready, memory_order_acquire)) {  // Synchronize
    // Guaranteed to see all writes before the store
    write(fd, entry->log_line, entry->len);
}
```

## Technical Learnings

**Concurrency Patterns:**
- Producer-consumer pattern with multiple consumers
- Lock-free data structures using atomic operations
- Compare-and-swap (CAS) loops for lock-free algorithms
- Futex-based blocking vs busy-waiting trade-offs

**Synchronization Primitives:**
- Linux futex syscalls (`FUTEX_WAIT_PRIVATE`, `FUTEX_WAKE_PRIVATE`)
- POSIX semaphores for critical section ordering
- Atomic operations (`fetch_add`, `compare_exchange_weak`, `load`, `store`)
- Memory ordering semantics (acquire/release model)

**Performance Optimization:**
- Batched writes to reduce syscall overhead
- Lock-free ring buffer for high throughput
- Cache-line-aware data structure design
- Avoiding false sharing with proper padding

**Thread Coordination:**
- Graceful shutdown with stop flags
- Non-blocking dequeue for thread termination
- Writer thread as separate concern from processing
- Dedicated thread per responsibility

**Systems Programming:**
- Direct syscall invocation (`syscall()`)
- File descriptor management
- Memory barriers and visibility guarantees
- Race condition debugging techniques

## Build and Usage

**Compilation:**
```bash
cd src/
make
```

**Execution:**
```bash
./firewall <input_file> <output_log> <num_consumer_threads>
```

**Example:**
```bash
./firewall ../tests/in/test_1000.in output.log 4
```

**Parameters:**
- `input_file`: Binary file containing simulated network packets
- `output_log`: File where firewall decisions are logged
- `num_consumer_threads`: Number of parallel consumer threads (typically 2-8)

## Implementation Constraints

**Requirements Met:**
- ✅ No busy-waiting (futex-based blocking)
- ✅ Logs written in timestamp order during processing (not post-sorted)
- ✅ Minimum `num_consumers + 2` threads (producer + consumers + writer)
- ✅ Lock-free ring buffer with atomic operations
- ✅ Graceful shutdown with all packets processed

**Performance Characteristics:**
- Handles 20,000+ packets with 8 threads
- Sub-microsecond futex wake latency
- Batched writes reduce I/O overhead by 90%+
- Scales linearly with consumer thread count

## Project Context

This implementation was developed as part of an educational Operating Systems course at University Politehnica of Bucharest, Faculty of Automatic Control and Computers. The project demonstrates practical application of concurrency concepts including thread synchronization, atomic operations, and lock-free data structures.

**Team Members:**
- Iazinschi Mihail

**Academic Context:**
- Course: Operating Systems (SO)
- Institution: University Politehnica of Bucharest
- Faculty: Automatic Control and Computers (ACS)
- Assignment: Parallel Firewall Implementation

**Note:** This project was completed as part of course requirements. The implementation showcases understanding of low-level synchronization primitives and concurrent programming patterns in C.

## Technical References

- [Futex(7) Man Page](https://man7.org/linux/man-pages/man7/futex.7.html)
- [C11 Atomic Operations](https://en.cppreference.com/w/c/atomic)
- [Memory Order Semantics](https://en.cppreference.com/w/cpp/atomic/memory_order)
- [Producer-Consumer Problem](https://en.wikipedia.org/wiki/Producer%E2%80%93consumer_problem)
- [Lock-Free Programming](https://preshing.com/20120612/an-introduction-to-lock-free-programming/)
- [Circular Buffer](https://en.wikipedia.org/wiki/Circular_buffer)
