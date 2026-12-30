/* The driver compiles the module's apache2_util.c with its apache2_exec()
 * renamed: the APR implementation runs the child process through
 * apr_proc_create(), whose child side walks the pool cleanup chains in
 * apr_pool_cleanup_for_exec(). The driver reuses the bucket allocator
 * block memory after a pool clear, which overlaps the chains, so the
 * child crashed calling a corrupted function pointer. The driver provides
 * its own POSIX implementation under the original name instead (see
 * msc_regression_drv.c); the observable behaviour is the same.
 */
#define apache2_exec drv_apache2_exec_unused
#include "../apache2/apache2_util.c"