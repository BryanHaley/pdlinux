// hello_xpc.c - an XPC round trip through launchd: "serve" is a launchd job listening on a Mach service and echoing
// dictionaries, the default role connects to it, sends one, and prints the reply
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef void *xpc_object_t;
typedef void *xpc_connection_t;
typedef const struct _xpc_type_s *xpc_type_t;
typedef void (^xpc_handler_t)(xpc_object_t);
extern const struct _xpc_type_s _xpc_type_connection, _xpc_type_dictionary, _xpc_type_error;
xpc_connection_t xpc_connection_create_mach_service(const char *, void *, unsigned long long);
void xpc_connection_set_event_handler(xpc_connection_t, xpc_handler_t);
void xpc_connection_resume(xpc_connection_t);
void xpc_connection_send_message(xpc_connection_t, xpc_object_t);
xpc_object_t xpc_connection_send_message_with_reply_sync(xpc_connection_t, xpc_object_t);
xpc_object_t xpc_dictionary_create(const char *const *, const xpc_object_t *, unsigned long);
xpc_object_t xpc_dictionary_create_reply(xpc_object_t);
void xpc_dictionary_set_string(xpc_object_t, const char *, const char *);
void xpc_dictionary_set_int64(xpc_object_t, const char *, long long);
const char *xpc_dictionary_get_string(xpc_object_t, const char *);
long long xpc_dictionary_get_int64(xpc_object_t, const char *);
xpc_type_t xpc_get_type(xpc_object_t);
char *xpc_copy_description(xpc_object_t);
void dispatch_main(void);
int printf(const char *, ...);
int strcmp(const char *, const char *);
int getpid(void);

#define SERVICE "org.puredarwin.test.xpc"

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "serve")) {
		xpc_connection_t listener = xpc_connection_create_mach_service(SERVICE, 0, 1); // LISTENER
		xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
			if (xpc_get_type(peer) != &_xpc_type_connection)
				return;
			xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
				if (xpc_get_type(msg) != &_xpc_type_dictionary)
					return;
				xpc_object_t reply = xpc_dictionary_create_reply(msg);
				const char *text = xpc_dictionary_get_string(msg, "text");
				xpc_dictionary_set_string(reply, "echo", text ? text : "(none)");
				xpc_dictionary_set_int64(reply, "server_pid", getpid());
				xpc_connection_send_message(peer, reply);
			});
			xpc_connection_resume(peer);
		});
		xpc_connection_resume(listener);
		dispatch_main();
	}
	xpc_connection_t c = xpc_connection_create_mach_service(SERVICE, 0, 0);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { (void)e; });
	xpc_connection_resume(c);
	xpc_object_t msg = xpc_dictionary_create(0, 0, 0);
	xpc_dictionary_set_string(msg, "text", "hello over XPC");
	xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c, msg);
	if (xpc_get_type(reply) != &_xpc_type_dictionary) {
		printf("no reply: %s\n", xpc_copy_description(reply));
		return 1;
	}
	printf("reply: %s, from server pid %lld, client pid %d\n", xpc_dictionary_get_string(reply, "echo"),
	       xpc_dictionary_get_int64(reply, "server_pid"), getpid());
	return 0;
}
