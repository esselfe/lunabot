AC_INIT([lunabot], [0.6.5], [], [lunabot])
AM_INIT_AUTOMAKE([foreign subdir-objects -Wall -Werror])
AC_CONFIG_MACRO_DIRS([m4])
AC_PROG_CC
AM_PROG_AR
LT_INIT([dlopen disable-static])

CFLAGS="-g -O0"

PKG_CHECK_MODULES([MICROHTTPD], [libmicrohttpd])
PKG_CHECK_MODULES([JSON_C], [json-c])
PKG_CHECK_MODULES([OPENSSL], [openssl >= 3.3.0])
PKG_CHECK_MODULES([CURL], [libcurl])

AX_PTHREAD([], [AC_MSG_ERROR([pthread is required])])
AC_SEARCH_LIBS([dlopen], [dl], [], [AC_MSG_ERROR([dlopen is required])])

AC_CONFIG_FILES([Makefile src/Makefile src/lib/Makefile])
AC_OUTPUT
