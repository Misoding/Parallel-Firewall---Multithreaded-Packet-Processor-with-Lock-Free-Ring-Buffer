// SPDX-License-Identifier: BSD-3-Clause

#include <pthread.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <semaphore.h>
#include <sys/syscall.h>
#include <stdatomic.h>
#include <limits.h>
#include <string.h>
#include <linux/futex.h>
#include "consumer.h"
#include "ring_buffer.h"
#include "packet.h"
#include "utils.h"

static int futex_wake(atomic_int *futex, int num_to_wake)
{
	return syscall(SYS_futex, futex, FUTEX_WAKE_PRIVATE, num_to_wake, NULL, NULL, 0);
}

typedef struct res_struct {
	char log_line[128];
	int len;
	atomic_int ready;
} res_struct;

typedef struct log_struct_syncro {
	int fout;
	sem_t dequeue_lock;
	atomic_ulong pack_idx;
	atomic_ulong next_write_idx;
	res_struct *res;
	size_t max_res;
	atomic_int futex_notification;
	atomic_int wactive;
	pthread_t wthread;
} log_struct_syncro;
static log_struct_syncro *log_struc;
static void *writer_thread_func(void *arg)
{
	(void) arg;
	char buf[2000];

	while (atomic_load_explicit(&log_struc->wactive, memory_order_acquire)) {
		unsigned long write_idx = atomic_load_explicit(&log_struc->next_write_idx, memory_order_acquire);
		int buf_pos = 0;
		int write_flag = 0;

		for (int i = 0; i < 16 && write_idx < log_struc->max_res; i++) {
			res_struct *entry = &log_struc->res[write_idx];

			if (atomic_load_explicit(&entry->ready, memory_order_acquire) == 0)
				break;

			if (buf_pos + entry->len < (int)sizeof(buf)) {
				memcpy(buf + buf_pos, entry->log_line, entry->len);
				buf_pos += entry->len;
				write_idx++;
				write_flag = 1;
			} else {
				break;
			}
		}

		if (buf_pos > 0) {
			write(log_struc->fout, buf, buf_pos);
			atomic_store_explicit(&log_struc->next_write_idx, write_idx, memory_order_release);
		}

		if (!write_flag) {
			int futex_val = atomic_load_explicit(&log_struc->futex_notification, memory_order_acquire);

			write_idx = atomic_load_explicit(&log_struc->next_write_idx, memory_order_acquire);

			if (write_idx < log_struc->max_res) {
				res_struct *entry = &log_struc->res[write_idx];

				if (atomic_load_explicit(&entry->ready, memory_order_acquire) == 0) {
					struct timespec waiting = {.tv_sec = 0, .tv_nsec = 500000};

					syscall(SYS_futex, &log_struc->futex_notification, FUTEX_WAIT_PRIVATE,
							futex_val, &waiting, NULL, 0);
				}
			} else {
				struct timespec waiting = {.tv_sec = 0, .tv_nsec = 1000000};

				syscall(SYS_futex, &log_struc->futex_notification, FUTEX_WAIT_PRIVATE,
						futex_val, &waiting, NULL, 0);
			}
		}
	}
	return NULL;
}
void *consumer_thread_func(void *arg)
{
	/* TODO: implement consumer thread */
	so_consumer_ctx_t *ctx = (so_consumer_ctx_t *)arg;
	char cons_buf[PKT_SZ];
	ssize_t sz;
	unsigned long cons_id;

	while (1) {
		sem_wait(&log_struc->dequeue_lock);
		sz = ring_buffer_dequeue(ctx->producer_rb, cons_buf, PKT_SZ);

		if (sz == 0) {
			sem_post(&log_struc->dequeue_lock);
			break;
		}

		if (sz != PKT_SZ) {
			sem_post(&log_struc->dequeue_lock);
			continue;
		}
		cons_id = atomic_fetch_add_explicit(&log_struc->pack_idx, 1, memory_order_acq_rel);
		sem_post(&log_struc->dequeue_lock);

		if (cons_id >= log_struc->max_res)
			continue;
		struct so_packet_t *pkt = (struct so_packet_t *)cons_buf;
		so_action_t action = process_packet(pkt);
		unsigned long hash = packet_hash(pkt);
		unsigned long timestamp = pkt->hdr.timestamp;
		res_struct *entry = &log_struc->res[cons_id];

		entry->len = sprintf(entry->log_line, "%s %016lx %lu\n", RES_TO_STR(action), hash, timestamp);
		atomic_store_explicit(&entry->ready, 1, memory_order_release);
		atomic_fetch_add_explicit(&log_struc->futex_notification, 1, memory_order_release);
		futex_wake(&log_struc->futex_notification, 1);
	}
	return NULL;
}
void consumer_thread(so_consumer_ctx_t *ctx)
{
	consumer_thread_func(ctx);
}
int create_consumers(pthread_t *tids,
					 int num_consumers,
					 struct so_ring_buffer_t *rb,
					 const char *out_filename)
{
	int fout = open(out_filename, O_RDWR | O_CREAT | O_TRUNC, 0666);

	log_struc = malloc(sizeof(log_struct_syncro));
	log_struc->fout = fout;
	atomic_init(&log_struc->pack_idx, 0);
	atomic_init(&log_struc->next_write_idx, 0);
	sem_init(&log_struc->dequeue_lock, 0, 1);
	log_struc->max_res = 30000;
	log_struc->res = calloc(log_struc->max_res, sizeof(res_struct));

	for (size_t i = 0; i < log_struc->max_res; i++)
		atomic_init(&log_struc->res[i].ready, 0);
	atomic_init(&log_struc->futex_notification, 0);
	atomic_init(&log_struc->wactive, 1);
	pthread_create(&log_struc->wthread, NULL, writer_thread_func, NULL);
	so_consumer_ctx_t *ctx = malloc(sizeof(so_consumer_ctx_t));

	ctx->producer_rb = rb;

	for (int i = 0; i < num_consumers; i++)
		pthread_create(&tids[i], NULL, consumer_thread_func, ctx);
	return num_consumers;
}
void clean_cons(void)
{
	atomic_store_explicit(&log_struc->wactive, 0, memory_order_release);
	atomic_fetch_add_explicit(&log_struc->futex_notification, 1, memory_order_release);
	futex_wake(&log_struc->futex_notification, 1);
	pthread_join(log_struc->wthread, NULL);
	unsigned long write_idx = atomic_load_explicit(&log_struc->next_write_idx, memory_order_acquire);

	while (write_idx < log_struc->max_res) {
		res_struct *entry = &log_struc->res[write_idx];

		if (atomic_load_explicit(&entry->ready, memory_order_acquire) == 0)
			break;
		write(log_struc->fout, entry->log_line, entry->len);
		write_idx++;
	}
	free(log_struc->res);
	sem_destroy(&log_struc->dequeue_lock);
	close(log_struc->fout);
	free(log_struc);
	log_struc = NULL;
}
