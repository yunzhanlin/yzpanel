package executor

// GCC's default garbage-collection growth uses machine RAM, while this build
// runs under a smaller cgroup. The generated fileinfo/libmagic table exceeded
// that cgroup with a single cc1 on Debian 12. Collect compiler garbage sooner;
// retain -O2, the module, and the original task memory limits.
// https://gcc.gnu.org/onlinedocs/gccint/General-Parameters.html
func phpCompilerConfigureArgs() []string {
	const flags = "-O2 --param=ggc-min-expand=10 --param=ggc-min-heapsize=32768"
	return []string{
		"CC=/usr/bin/gcc",
		"CXX=/usr/bin/g++",
		"CFLAGS=" + flags,
		"CXXFLAGS=" + flags,
	}
}
