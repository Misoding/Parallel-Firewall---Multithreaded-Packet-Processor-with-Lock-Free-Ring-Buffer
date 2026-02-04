// SPDX-License-Identifier: BSD-3-Clause

#include "ring_buffer.h"
#include <stdlib.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>

static int futex_wait_syscall(atomic_int *addr, int val)
{
	return syscall(SYS_futex, addr, FUTEX_WAIT_PRIVATE, val, NULL, NULL, 0);
}

static int futex_wake_syscall(atomic_int *addr, int count)
{
	return syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, count, NULL, NULL, 0);
}

int ring_buffer_init(so_ring_buffer_t *ring, size_t cap)
{
	/* TODO: implement ring_buffer_init */
	ring->cap = cap;
	ring->len = 0;
	atomic_init(&ring->read_pos, 0);
	atomic_init(&ring->write_pos, 0);
	ring->data = malloc(cap);
	atomic_init(&ring->futex_elements, 0);
	atomic_init(&ring->futex_empty, (int)cap);
	atomic_init(&ring->stop, 0);
	return 0;
}

ssize_t ring_buffer_enqueue(so_ring_buffer_t *ring, void *data, size_t size)
{
	/* TODO: implement ring_buffer_enqueue */
	size_t write_sz;

	if (size > ring->cap)
		write_sz = ring->cap;
	else
		write_sz = size;

	while (1) {
		if (atomic_load_explicit(&ring->stop, memory_order_acquire))
			return -1;
		int free_spaces = atomic_load_explicit(&ring->futex_empty, memory_order_acquire);

		if ((size_t)free_spaces >= write_sz) {
			if (atomic_compare_exchange_weak_explicit(
				&ring->futex_empty, &free_spaces, free_spaces - (int)write_sz,
				memory_order_acq_rel, memory_order_acquire))
				break;
			continue;
		}
		futex_wait_syscall(&ring->futex_empty, free_spaces);
	}
	size_t begin_write_pos = atomic_fetch_add_explicit(&ring->write_pos, write_sz, memory_order_acq_rel);

	for (size_t i = 0; i < write_sz; i++)
		ring->data[(begin_write_pos + i) % ring->cap] = ((char *)data)[i];
	atomic_fetch_add_explicit(&ring->futex_elements, (int)write_sz, memory_order_release);
	futex_wake_syscall(&ring->futex_elements, INT_MAX);
	return write_sz;
}

ssize_t ring_buffer_dequeue(so_ring_buffer_t *ring, void *data, size_t size)
{
	/* TODO: Implement ring_buffer_dequeue */
	while (1) {
		int elements = atomic_load_explicit(&ring->futex_elements, memory_order_acquire);

		if (atomic_load_explicit(&ring->stop, memory_order_acquire)) {
			if (elements == 0)
				return 0;
		}

		if (elements > 0) {
			size_t read_sz;

			if (size < (size_t)elements)
				read_sz = size;
			else
				read_sz = (size_t) elements;
			int expec = atomic_load_explicit(&ring->futex_elements, memory_order_acquire);

			if (expec < (int)read_sz)
				read_sz = (size_t)expec;

			if (read_sz > 0 && atomic_compare_exchange_weak_explicit(
				&ring->futex_elements, &expec, expec - (int)read_sz,
				memory_order_acq_rel, memory_order_acquire)) {
				size_t read_start = atomic_fetch_add_explicit(&ring->read_pos, read_sz, memory_order_acq_rel);

				for (size_t i = 0; i < read_sz; i++)
					((char *)data)[i] = ring->data[(read_start + i) % ring->cap];
				atomic_fetch_add_explicit(&ring->futex_empty, (int)read_sz, memory_order_release);
				futex_wake_syscall(&ring->futex_empty, 1);
				return read_sz;
			}
			continue;
		}
		futex_wait_syscall(&ring->futex_elements, elements);
	}
}

void ring_buffer_destroy(so_ring_buffer_t *ring)
{
	/* TODO: Implement ring_buffer_destroy */

	if (ring->data != NULL) {
		free(ring->data);
		ring->data = NULL;
	}
}

void ring_buffer_stop(so_ring_buffer_t *ring)
{
	/* TODO: Implement ring_buffer_stop */
	atomic_store_explicit(&ring->stop, 1, memory_order_release);
	futex_wake_syscall(&ring->futex_elements, INT_MAX);
	futex_wake_syscall(&ring->futex_empty, INT_MAX);
}
