// xcbthreads.c - two threads on one xcb connection as Mesa's swapchain uses it: one waits for Present events, the
// other makes get_geometry round trips, while the main thread resizes the window; any thread stuck for seconds is a hang
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <xcb/xcb.h>
#include <xcb/present.h>

static xcb_connection_t *c;
static xcb_window_t win;
static xcb_special_event_t *se;
static atomic_long events, trips;
static atomic_int stop;

static void *event_thread(void *unused)
{
	(void)unused;
	while (!atomic_load(&stop)) {
		xcb_generic_event_t *ev = xcb_wait_for_special_event(c, se);

		if (!ev)
			break;
		atomic_fetch_add(&events, 1);
		free(ev);
	}
	return NULL;
}

static void *trip_thread(void *unused)
{
	(void)unused;
	while (!atomic_load(&stop)) {
		xcb_get_geometry_reply_t *g = xcb_get_geometry_reply(c, xcb_get_geometry(c, win), NULL);

		if (!g)
			break;
		atomic_fetch_add(&trips, 1);
		free(g);
	}
	return NULL;
}

int main(void)
{
	pthread_t a, b;
	int failures = 0;

	c = xcb_connect(NULL, NULL);
	if (xcb_connection_has_error(c)) {
		printf("xcbthreads: no X display\n");
		return 2;
	}
	xcb_screen_t *scr = xcb_setup_roots_iterator(xcb_get_setup(c)).data;

	win = xcb_generate_id(c);
	xcb_create_window(c, XCB_COPY_FROM_PARENT, win, scr->root, 0, 0, 300, 200, 0, XCB_WINDOW_CLASS_INPUT_OUTPUT, scr->root_visual, 0, NULL);
	xcb_map_window(c, win);
	xcb_present_query_version_reply(c, xcb_present_query_version(c, 1, 0), NULL);
	xcb_present_event_t eid = xcb_generate_id(c);
	xcb_present_select_input(c, eid, win, XCB_PRESENT_EVENT_MASK_CONFIGURE_NOTIFY);
	se = xcb_register_for_special_xge(c, &xcb_present_id, eid, NULL);
	xcb_flush(c);
	pthread_create(&a, NULL, event_thread, NULL);
	pthread_create(&b, NULL, trip_thread, NULL);
	long lastev = 0, lasttrips = 0;
	int stalled = 0;
	for (int i = 0; i < 300; i++) {
		uint32_t v[2] = { 300 + (i * 7) % 500, 200 + (i * 13) % 400 };

		xcb_configure_window(c, win, XCB_CONFIG_WINDOW_WIDTH | XCB_CONFIG_WINDOW_HEIGHT, v);
		xcb_flush(c);
		usleep(20000);
		long e = atomic_load(&events), t = atomic_load(&trips);

		// round trips must keep going while resizes happen
		if (t == lasttrips) {
			if (++stalled > 150) {
				printf("xcbthreads: HUNG, the round trips stopped at %ld (events %ld)\n", t, e);
				return 1;
			}
		} else
			stalled = 0;
		lastev = e, lasttrips = t;
	}
	atomic_store(&stop, 1);
	printf("xcbthreads: %s, %ld events and %ld round trips\n", failures || atomic_load(&events) == 0 ? "no events" : "ok", lastev, lasttrips);
	return failures || atomic_load(&events) == 0;
}
