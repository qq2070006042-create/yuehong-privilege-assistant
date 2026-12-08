#ifndef UHIDROOT_LOG_H
#define UHIDROOT_LOG_H

/*
 * Release-only display/log suppression for the source-built UHIDRoot backend.
 * The assistant success gate is exit code + /proc/modules; these macros only
 * remove human-readable progress/help output. Functional file writes, agent
 * IPC (wres), machine-readable result tokens, paths, symbols, environment
 * names and command strings are intentionally left untouched.
 */
#ifdef UHIDROOT_RELEASE
#define UHIDROOT_LOG(...) ((void)0)
#define UHIDROOT_LOG_ERR(...) ((void)0)
#define UHIDROOT_PERROR(s) ((void)0)
#else
#define UHIDROOT_LOG(...) printf(__VA_ARGS__)
#define UHIDROOT_LOG_ERR(...) fprintf(stderr, __VA_ARGS__)
#define UHIDROOT_PERROR(s) perror(s)
#endif

#endif /* UHIDROOT_LOG_H */
