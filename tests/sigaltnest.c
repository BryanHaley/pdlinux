// a signal taken on the program's own signal stack, with a second one raised from inside its handler: the second
// delivery must not land on the frames of the first
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile int inner, outer;

static void on_usr2(int sig)
{
	volatile char pad[2048];
	memset((char *)pad, 0x5a, sizeof(pad));
	inner++;
}

static void on_usr1(int sig)
{
	raise(SIGUSR2);
	outer++;
}

int main(void)
{
	static char alt[64 * 1024];
	stack_t ss = { .ss_sp = alt, .ss_size = sizeof(alt) };
	struct sigaction a = { .sa_handler = on_usr1, .sa_flags = SA_ONSTACK };
	struct sigaction b = { .sa_handler = on_usr2 };

	if (sigaltstack(&ss, NULL) || sigaction(SIGUSR1, &a, NULL) || sigaction(SIGUSR2, &b, NULL))
		return perror("setup"), 1;
	for (int i = 0; i < 100; i++)
		raise(SIGUSR1);
	printf("sigaltnest: outer %d inner %d\n", outer, inner);
	return outer == 100 && inner == 100 ? 0 : 1;
}
