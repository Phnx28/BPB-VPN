#include "my_application.h"

#include <flutter_linux/flutter_linux.h>
#include <glib/gstdio.h>
#include <gtk/gtk.h>
#include <libsecret/secret.h>
#include <sys/stat.h>

#include "flutter/generated_plugin_registrant.h"

struct _MyApplication {
  GtkApplication parent_instance;
  char** dart_entrypoint_arguments;
  FlMethodChannel* desktop_channel;
  GtkWindow* window;
};

G_DEFINE_TYPE(MyApplication, my_application, GTK_TYPE_APPLICATION)

static void respond_value(FlMethodCall* method_call, FlValue* value) {
  g_autoptr(FlMethodResponse) response =
      FL_METHOD_RESPONSE(fl_method_success_response_new(value));
  fl_method_call_respond(method_call, response, nullptr);
}

static void respond_error(FlMethodCall* method_call, const gchar* code,
                          const gchar* message) {
  g_autoptr(FlMethodResponse) response =
      FL_METHOD_RESPONSE(fl_method_error_response_new(code, message, nullptr));
  fl_method_call_respond(method_call, response, nullptr);
}

static const gchar* string_arg(FlValue* args, const gchar* key,
                               const gchar* fallback) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    return fallback;
  }
  FlValue* value = fl_value_lookup_string(args, key);
  if (value == nullptr || fl_value_get_type(value) != FL_VALUE_TYPE_STRING) {
    return fallback;
  }
  return fl_value_get_string(value);
}

// Shows a native GTK dialog and returns the chosen path, or nullptr when cancelled.
static gchar* choose_file(GtkWindow* window, const gchar* title,
                          GtkFileChooserAction action, const gchar* suggested,
                          FlValue* extensions) {
  const gchar* accept =
      action == GTK_FILE_CHOOSER_ACTION_SAVE ? "_Save" : "_Open";
  GtkFileChooserNative* dialog = gtk_file_chooser_native_new(
      title, window, action, accept, "_Cancel");
  GtkFileChooser* chooser = GTK_FILE_CHOOSER(dialog);
  if (suggested != nullptr) {
    gtk_file_chooser_set_current_name(chooser, suggested);
  }
  if (action == GTK_FILE_CHOOSER_ACTION_SAVE) {
    gtk_file_chooser_set_do_overwrite_confirmation(chooser, TRUE);
  }
  if (extensions != nullptr &&
      fl_value_get_type(extensions) == FL_VALUE_TYPE_LIST &&
      fl_value_get_length(extensions) > 0) {
    GtkFileFilter* filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "Supported files");
    for (size_t i = 0; i < fl_value_get_length(extensions); i++) {
      FlValue* item = fl_value_get_list_value(extensions, i);
      if (fl_value_get_type(item) != FL_VALUE_TYPE_STRING) {
        continue;
      }
      g_autofree gchar* pattern =
          g_strdup_printf("*.%s", fl_value_get_string(item));
      gtk_file_filter_add_pattern(filter, pattern);
    }
    gtk_file_chooser_add_filter(chooser, filter);
  }
  GtkFileFilter* all = gtk_file_filter_new();
  gtk_file_filter_set_name(all, "All files");
  gtk_file_filter_add_pattern(all, "*");
  gtk_file_chooser_add_filter(chooser, all);

  gchar* filename = nullptr;
  if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
    filename = gtk_file_chooser_get_filename(chooser);
  }
  g_object_unref(dialog);
  return filename;
}

static void pick_file(FlMethodCall* method_call, GtkWindow* window) {
  FlValue* args = fl_method_call_get_args(method_call);
  FlValue* extensions =
      args == nullptr ? nullptr : fl_value_lookup_string(args, "extensions");
  g_autofree gchar* filename = choose_file(
      window, string_arg(args, "title", "Open file"), GTK_FILE_CHOOSER_ACTION_OPEN,
      nullptr, extensions);
  if (filename == nullptr) {
    respond_value(method_call, fl_value_new_null());
    return;
  }
  GStatBuf info;
  if (g_stat(filename, &info) != 0 || !S_ISREG(info.st_mode)) {
    respond_error(method_call, "IO", "The chosen path is not a regular file.");
    return;
  }
  if (info.st_size > 1 << 20) {
    respond_error(method_call, "IO", "The file is too large (1 MiB maximum).");
    return;
  }
  gchar* contents = nullptr;
  gsize length = 0;
  g_autoptr(GError) error = nullptr;
  if (!g_file_get_contents(filename, &contents, &length, &error)) {
    respond_error(method_call, "IO", error->message);
    return;
  }
  g_autofree gchar* basename = g_path_get_basename(filename);
  FlValue* result = fl_value_new_map();
  fl_value_set_string(result, "name", fl_value_new_string(basename));
  fl_value_set_string(result, "data",
                      fl_value_new_uint8_list((const uint8_t*)contents, length));
  respond_value(method_call, result);
  g_free(contents);
}

static void save_file(FlMethodCall* method_call, GtkWindow* window) {
  FlValue* args = fl_method_call_get_args(method_call);
  FlValue* data = args == nullptr ? nullptr : fl_value_lookup_string(args, "data");
  if (data == nullptr || fl_value_get_type(data) != FL_VALUE_TYPE_UINT8_LIST) {
    respond_error(method_call, "ARG", "The content is missing.");
    return;
  }
  const gchar* suggested = string_arg(args, "name", "file");
  g_autofree gchar* filename = choose_file(
      window, string_arg(args, "title", "Save file"), GTK_FILE_CHOOSER_ACTION_SAVE,
      suggested, nullptr);
  if (filename == nullptr) {
    respond_value(method_call, fl_value_new_null());
    return;
  }
  const uint8_t* bytes = fl_value_get_uint8_list(data);
  gsize length = fl_value_get_length(data);
  g_autoptr(GError) error = nullptr;
  if (!g_file_set_contents(filename, (const gchar*)bytes, (gssize)length, &error)) {
    respond_error(method_call, "IO", error->message);
    return;
  }
  respond_value(method_call, fl_value_new_string(filename));
}

static void open_url(FlMethodCall* method_call, GtkWindow* window) {
  FlValue* args = fl_method_call_get_args(method_call);
  const gchar* uri = string_arg(args, "url", "");
  if (!g_str_has_prefix(uri, "https://") && !g_str_has_prefix(uri, "http://")) {
    respond_value(method_call, fl_value_new_bool(FALSE));
    return;
  }
  g_autoptr(GError) error = nullptr;
  gboolean opened =
      g_app_info_launch_default_for_uri(uri, nullptr, &error);
  (void)window;
  respond_value(method_call, fl_value_new_bool(opened));
}

static void notify(FlMethodCall* method_call, GtkWindow* window) {
  FlValue* args = fl_method_call_get_args(method_call);
  const gchar* title = string_arg(args, "title", "BPB");
  const gchar* body = string_arg(args, "body", "");
  GtkApplication* application = gtk_window_get_application(window);
  if (application != nullptr) {
    GNotification* notification = g_notification_new(title);
    if (body[0] != '\0') {
      g_notification_set_body(notification, body);
    }
    g_application_send_notification(G_APPLICATION(application), "bpb", notification);
    g_object_unref(notification);
  }
  respond_value(method_call, fl_value_new_null());
}

// Unlocking the login keyring. flutter_secure_storage_linux writes its secrets to the
// Secret Service default collection (SECRET_COLLECTION_DEFAULT) through the libsecret
// simple API, and its own unlock blocks the GTK thread while the desktop prompts. This
// path unlocks the same collection asynchronously; gnome-keyring (or another service)
// shows the password prompt itself, so no password enters BPB.
#define UNLOCK_TIMEOUT_SECONDS 120

typedef struct {
  FlMethodCall* method_call;
  GCancellable* cancellable;
  SecretService* service;
  guint timeout_id;
} UnlockRequest;

// One prompt at a time: a second call while a prompt is pending answers false.
static UnlockRequest* pending_unlock = nullptr;

static void unlock_request_free(UnlockRequest* request) {
  if (pending_unlock == request) {
    pending_unlock = nullptr;
  }
  if (request->timeout_id != 0) {
    g_source_remove(request->timeout_id);
  }
  g_clear_object(&request->method_call);
  g_clear_object(&request->service);
  g_clear_object(&request->cancellable);
  g_free(request);
}

// Answers the Dart call once; a timeout or the async completion may race, and the
// slow one becomes a no-op.
static void respond_unlocked(UnlockRequest* request, gboolean unlocked) {
  if (request->method_call == nullptr) {
    return;
  }
  respond_value(request->method_call, fl_value_new_bool(unlocked));
  g_clear_object(&request->method_call);
}

static gboolean unlock_timed_out(gpointer user_data) {
  UnlockRequest* request = static_cast<UnlockRequest*>(user_data);
  request->timeout_id = 0;
  respond_unlocked(request, FALSE);
  // The pending Secret Service call owns the request until its callback runs.
  g_cancellable_cancel(request->cancellable);
  return G_SOURCE_REMOVE;
}

static void unlock_finished_cb(GObject* source, GAsyncResult* result,
                               gpointer user_data) {
  (void)source;
  UnlockRequest* request = static_cast<UnlockRequest*>(user_data);
  g_autoptr(GError) error = nullptr;
  gint count = secret_service_unlock_finish(request->service, result, nullptr,
                                            &error);
  respond_unlocked(request, error == nullptr && count > 0);
  unlock_request_free(request);
}

static void unlock_collection_cb(GObject* source, GAsyncResult* result,
                                 gpointer user_data) {
  (void)source;
  UnlockRequest* request = static_cast<UnlockRequest*>(user_data);
  g_autoptr(GError) error = nullptr;
  g_autoptr(SecretCollection) collection =
      secret_collection_for_alias_finish(result, &error);
  if (collection == nullptr) {
    // No default collection: let the wizard fall back to its write probe rather
    // than guessing whether the storage is usable.
    respond_unlocked(request, FALSE);
    unlock_request_free(request);
    return;
  }
  if (!secret_collection_get_locked(collection)) {
    respond_unlocked(request, TRUE);
    unlock_request_free(request);
    return;
  }
  GList* objects = g_list_append(nullptr, g_object_ref(collection));
  // The service may unlock the whole collection when the user accepts; count > 0
  // at completion means it is unlocked now.
  secret_service_unlock(request->service, objects, request->cancellable,
                        unlock_finished_cb, request);
  g_list_free_full(objects, g_object_unref);
}

static void unlock_service_cb(GObject* source, GAsyncResult* result,
                              gpointer user_data) {
  (void)source;
  UnlockRequest* request = static_cast<UnlockRequest*>(user_data);
  g_autoptr(GError) error = nullptr;
  SecretService* service = secret_service_get_finish(result, &error);
  if (service == nullptr) {
    respond_unlocked(request, FALSE);
    unlock_request_free(request);
    return;
  }
  request->service = service;
  secret_collection_for_alias(service, SECRET_COLLECTION_DEFAULT,
                              SECRET_COLLECTION_NONE, request->cancellable,
                              unlock_collection_cb, request);
}

static void unlock_keyring(FlMethodCall* method_call) {
  if (pending_unlock != nullptr) {
    respond_value(method_call, fl_value_new_bool(FALSE));
    return;
  }
  UnlockRequest* request = g_new0(UnlockRequest, 1);
  request->method_call = FL_METHOD_CALL(g_object_ref(method_call));
  request->cancellable = g_cancellable_new();
  request->timeout_id =
      g_timeout_add_seconds(UNLOCK_TIMEOUT_SECONDS, unlock_timed_out, request);
  pending_unlock = request;
  // D-Bus activation of an installed Secret Service is fine here: the user asked
  // for the keyring, and a service with no default collection answers false below.
  secret_service_get(SECRET_SERVICE_NONE, request->cancellable,
                     unlock_service_cb, request);
}

static void desktop_method_call_cb(FlMethodChannel* channel,
                                   FlMethodCall* method_call,
                                   gpointer user_data) {
  (void)channel;
  GtkWindow* window = GTK_WINDOW(user_data);
  const gchar* method = fl_method_call_get_name(method_call);
  if (g_strcmp0(method, "pickFile") == 0) {
    pick_file(method_call, window);
  } else if (g_strcmp0(method, "saveFile") == 0) {
    save_file(method_call, window);
  } else if (g_strcmp0(method, "openUrl") == 0) {
    open_url(method_call, window);
  } else if (g_strcmp0(method, "notify") == 0) {
    notify(method_call, window);
  } else if (g_strcmp0(method, "unlockKeyring") == 0) {
    unlock_keyring(method_call);
  } else {
    respond_error(method_call, "UNKNOWN", "Unknown desktop method.");
  }
}

static void invoke_desktop_command(MyApplication* self, const gchar* method) {
  if (self->desktop_channel == nullptr) {
    return;
  }
  fl_method_channel_invoke_method(self->desktop_channel, method, nullptr,
                                  nullptr, nullptr, nullptr);
}

static void my_application_activate(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);
  if (self->window != nullptr) {
    gtk_window_present(self->window);
    return;
  }
  GtkWindow* window =
      GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(application)));
  self->window = window;
  g_signal_connect(window, "destroy", G_CALLBACK(gtk_widget_destroyed),
                   &self->window);
  gtk_window_set_title(window, "BPB");
  gtk_window_set_default_size(window, 520, 900);
  gtk_widget_set_size_request(GTK_WIDGET(window), 420, 600);
  gtk_window_set_icon_name(window, "bpb");
  gtk_widget_show(GTK_WIDGET(window));

  g_autoptr(FlDartProject) project = fl_dart_project_new();
  fl_dart_project_set_dart_entrypoint_arguments(
      project, self->dart_entrypoint_arguments);
  FlView* view = fl_view_new(project);
  gtk_widget_show(GTK_WIDGET(view));
  gtk_container_add(GTK_CONTAINER(window), GTK_WIDGET(view));
  fl_register_plugins(FL_PLUGIN_REGISTRY(view));

  FlBinaryMessenger* messenger =
      fl_engine_get_binary_messenger(fl_view_get_engine(view));
  self->desktop_channel = fl_method_channel_new(
      messenger, "bpb/desktop", FL_METHOD_CODEC(fl_standard_method_codec_new()));
  fl_method_channel_set_method_call_handler(
      self->desktop_channel, desktop_method_call_cb, window, nullptr);

  gtk_widget_grab_focus(GTK_WIDGET(view));
}

static void my_application_dispose(GObject* object) {
  MyApplication* self = MY_APPLICATION(object);
  g_clear_pointer(&self->dart_entrypoint_arguments, g_strfreev);
  g_clear_object(&self->desktop_channel);
  G_OBJECT_CLASS(my_application_parent_class)->dispose(object);
}

/// One instance owns the window and session; later launches forward their command
/// line here over D-Bus, so "Connect or Disconnect" toggles the running app.
static gint my_application_command_line(GApplication* application,
                                        GApplicationCommandLine* command_line) {
  MyApplication* self = MY_APPLICATION(application);
  int argc = 0;
  gchar** argv = g_application_command_line_get_arguments(command_line, &argc);
  gboolean toggle = FALSE;
  for (int i = 1; i < argc; i++) {
    if (g_strcmp0(argv[i], "--toggle") == 0) {
      toggle = TRUE;
    }
  }
  if (self->window == nullptr) {
    // First instance: hand the arguments to Dart through the Flutter entrypoint.
    g_clear_pointer(&self->dart_entrypoint_arguments, g_strfreev);
    self->dart_entrypoint_arguments = g_new0(gchar*, argc);
    for (int i = 1; i < argc; i++) {
      self->dart_entrypoint_arguments[i - 1] = g_strdup(argv[i]);
    }
    g_application_activate(application);
  } else {
    gtk_window_present(self->window);
    if (toggle) {
      invoke_desktop_command(self, "toggle");
    }
  }
  g_strfreev(argv);
  return 0;
}

static void my_application_class_init(MyApplicationClass* klass) {
  G_APPLICATION_CLASS(klass)->command_line = my_application_command_line;
  G_APPLICATION_CLASS(klass)->activate = my_application_activate;
  G_OBJECT_CLASS(klass)->dispose = my_application_dispose;
}

static void my_application_init(MyApplication* self) {
  self->dart_entrypoint_arguments = nullptr;
  self->desktop_channel = nullptr;
  self->window = nullptr;
  // Without a session bus there is no way to forward a later --toggle, so keep the
  // old standalone behaviour instead of failing to start.
  GApplicationFlags flags = G_APPLICATION_HANDLES_COMMAND_LINE;
  if (g_getenv("DBUS_SESSION_BUS_ADDRESS") == nullptr) {
    flags = static_cast<GApplicationFlags>(flags | G_APPLICATION_NON_UNIQUE);
  }
  g_application_set_flags(G_APPLICATION(self), flags);
}

MyApplication* my_application_new() {
  // Match the GTK program name to the application ID so the desktop maps the
  // running window to com.bpb.bpb.desktop.
  g_set_prgname(APPLICATION_ID);
  return MY_APPLICATION(g_object_new(
      my_application_get_type(), "application-id", APPLICATION_ID, nullptr));
}
