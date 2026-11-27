#ifndef RUNNER_MY_APPLICATION_H_
#define RUNNER_MY_APPLICATION_H_

#include <gtk/gtk.h>

G_BEGIN_DECLS

#define MY_TYPE_APPLICATION my_application_get_type()
G_DECLARE_FINAL_TYPE(MyApplication, my_application, MY, APPLICATION, GtkApplication)

/**
 * Creates the BPB application. The first launch passes its command line (for example
 * --toggle) to the Dart entrypoint; later launches forward --toggle to the running
 * instance, and closing the window asks Dart to stop the session first.
 */
MyApplication* my_application_new();

G_END_DECLS

#endif  // RUNNER_MY_APPLICATION_H_
