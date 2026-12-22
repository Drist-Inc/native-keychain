#include <native_keychain/keychain.hpp>

#include <gio/gio.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

#define CHECK(expr)                                                                         \
    do {                                                                                    \
        if (!(expr)) {                                                                      \
            std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            std::abort();                                                                   \
        }                                                                                   \
    } while (0)

class PrivateDBusDaemon {
public:
    PrivateDBusDaemon() {
        int fds[2];
        CHECK(pipe(fds) == 0);
        pid_ = fork();
        CHECK(pid_ >= 0);
        if (pid_ == 0) {
            close(fds[0]);
            dup2(fds[1], STDOUT_FILENO);
            close(fds[1]);
            execl(NATIVE_KEYCHAIN_DBUS_DAEMON, NATIVE_KEYCHAIN_DBUS_DAEMON,
                  "--config-file=" NATIVE_KEYCHAIN_DBUS_CONF, "--print-address=1", "--nofork",
                  static_cast<char*>(nullptr));
            _exit(127);
        }
        close(fds[1]);
        char buf[512]{};
        std::string line;
        while (true) {
            const ssize_t n = read(fds[0], buf, sizeof(buf) - 1);
            if (n <= 0) break;
            line.append(buf, static_cast<std::size_t>(n));
            if (line.find('\n') != std::string::npos) break;
        }
        close(fds[0]);
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
            line.pop_back();
        }
        CHECK(!line.empty());
        address_ = std::move(line);
        setenv("DBUS_SESSION_BUS_ADDRESS", address_.c_str(), 1);
    }

    ~PrivateDBusDaemon() {
        if (pid_ > 0) {
            kill(pid_, SIGTERM);
            waitpid(pid_, nullptr, 0);
        }
    }

    const std::string& address() const { return address_; }

private:
    pid_t pid_ = -1;
    std::string address_;
};

struct MockItem {
    std::map<std::string, std::string> attrs;
    std::vector<uint8_t> secret;
    std::string label;
};

struct MockState {
    std::mutex mutex;
    std::map<std::string, MockItem> items;
    int next_id = 1;
    std::map<std::string, std::vector<uint8_t>> kwallet_entries;
    bool deny_secret_service = false;
    bool deny_kwallet = false;
};

constexpr const char* kServiceIntrospection = R"XML(
<node>
  <interface name="org.freedesktop.Secret.Service">
    <method name="OpenSession">
      <arg type="s" name="algorithm" direction="in"/>
      <arg type="v" name="input" direction="in"/>
      <arg type="v" name="output" direction="out"/>
      <arg type="o" name="result" direction="out"/>
    </method>
    <method name="SearchItems">
      <arg type="a{ss}" name="attributes" direction="in"/>
      <arg type="ao" name="unlocked" direction="out"/>
      <arg type="ao" name="locked" direction="out"/>
    </method>
    <method name="GetSecrets">
      <arg type="ao" name="items" direction="in"/>
      <arg type="o" name="session" direction="in"/>
      <arg type="a{o(oayays)}" name="secrets" direction="out"/>
    </method>
    <method name="Unlock">
      <arg type="ao" name="objects" direction="in"/>
      <arg type="ao" name="unlocked" direction="out"/>
      <arg type="o" name="prompt" direction="out"/>
    </method>
    <property name="Collections" type="ao" access="read"/>
  </interface>
</node>
)XML";

constexpr const char* kCollectionIntrospection = R"XML(
<node>
  <interface name="org.freedesktop.Secret.Collection">
    <method name="CreateItem">
      <arg type="a{sv}" name="properties" direction="in"/>
      <arg type="(oayays)" name="secret" direction="in"/>
      <arg type="b" name="replace" direction="in"/>
      <arg type="o" name="item" direction="out"/>
      <arg type="o" name="prompt" direction="out"/>
    </method>
    <method name="SearchItems">
      <arg type="a{ss}" name="attributes" direction="in"/>
      <arg type="ao" name="results" direction="out"/>
    </method>
    <property name="Items" type="ao" access="read"/>
    <property name="Label" type="s" access="readwrite"/>
    <property name="Locked" type="b" access="read"/>
  </interface>
</node>
)XML";

constexpr const char* kItemIntrospection = R"XML(
<node>
  <interface name="org.freedesktop.Secret.Item">
    <method name="Delete">
      <arg type="o" name="Prompt" direction="out"/>
    </method>
    <method name="GetSecret">
      <arg type="o" name="session" direction="in"/>
      <arg type="(oayays)" name="secret" direction="out"/>
    </method>
    <property name="Locked" type="b" access="read"/>
    <property name="Attributes" type="a{ss}" access="readwrite"/>
    <property name="Label" type="s" access="readwrite"/>
  </interface>
</node>
)XML";

constexpr const char* kSessionIntrospection = R"XML(
<node>
  <interface name="org.freedesktop.Secret.Session">
    <method name="Close"/>
  </interface>
</node>
)XML";

constexpr const char* kKWalletIntrospection = R"XML(
<node>
  <interface name="org.kde.KWallet">
    <method name="networkWallet">
      <arg type="s" name="wallet" direction="out"/>
    </method>
    <method name="open">
      <arg type="s" name="wallet" direction="in"/>
      <arg type="x" name="wId" direction="in"/>
      <arg type="s" name="appid" direction="in"/>
      <arg type="i" name="handle" direction="out"/>
    </method>
    <method name="hasEntry">
      <arg type="i" name="handle" direction="in"/>
      <arg type="s" name="folder" direction="in"/>
      <arg type="s" name="key" direction="in"/>
      <arg type="s" name="appid" direction="in"/>
      <arg type="b" name="exists" direction="out"/>
    </method>
    <method name="readEntry">
      <arg type="i" name="handle" direction="in"/>
      <arg type="s" name="folder" direction="in"/>
      <arg type="s" name="key" direction="in"/>
      <arg type="s" name="appid" direction="in"/>
      <arg type="ay" name="value" direction="out"/>
    </method>
    <method name="removeEntry">
      <arg type="i" name="handle" direction="in"/>
      <arg type="s" name="folder" direction="in"/>
      <arg type="s" name="key" direction="in"/>
      <arg type="s" name="appid" direction="in"/>
      <arg type="i" name="rc" direction="out"/>
    </method>
  </interface>
</node>
)XML";

struct MockServer {
    MockState* state = nullptr;
    GDBusConnection* conn = nullptr;
    GDBusNodeInfo* item_node = nullptr;
    std::map<std::string, guint> item_regs;
};

static void on_item_method(GDBusConnection*, const gchar*, const gchar* object_path, const gchar*,
                           const gchar* method_name, GVariant*, GDBusMethodInvocation* inv, gpointer user_data) {
    auto* srv = static_cast<MockServer*>(user_data);
    std::scoped_lock lock(srv->state->mutex);
    if (std::strcmp(method_name, "Delete") == 0) {
        srv->state->items.erase(object_path);
        g_dbus_method_invocation_return_value(inv, g_variant_new("(o)", "/"));
        return;
    }
    if (std::strcmp(method_name, "GetSecret") == 0) {
        const auto it = srv->state->items.find(object_path);
        if (it == srv->state->items.end()) {
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.Secret.Error.NoSuchObject", "missing");
            return;
        }
        GVariant* bytes = g_variant_new_fixed_array(
            G_VARIANT_TYPE_BYTE, it->second.secret.data(), it->second.secret.size(), 1);
        GVariant* empty = g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, "", 0, 1);
        g_dbus_method_invocation_return_value(
            inv, g_variant_new("((o@ay@ays))", "/org/freedesktop/secrets/session/s1", empty, bytes, "text/plain"));
        return;
    }
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", method_name);
}

static GVariant* on_item_get_prop(GDBusConnection*, const gchar*, const gchar* object_path, const gchar*,
                                  const gchar* prop_name, GError**, gpointer user_data) {
    auto* srv = static_cast<MockServer*>(user_data);
    std::scoped_lock lock(srv->state->mutex);
    if (std::strcmp(prop_name, "Locked") == 0) {
        return g_variant_new_boolean(FALSE);
    }
    const auto it = srv->state->items.find(object_path);
    if (std::strcmp(prop_name, "Label") == 0) {
        return g_variant_new_string(it != srv->state->items.end() ? it->second.label.c_str() : "");
    }
    if (std::strcmp(prop_name, "Attributes") == 0) {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("a{ss}"));
        if (it != srv->state->items.end()) {
            for (const auto& [k, v] : it->second.attrs) {
                g_variant_builder_add(&b, "{ss}", k.c_str(), v.c_str());
            }
        }
        return g_variant_builder_end(&b);
    }
    return nullptr;
}

static const GDBusInterfaceVTable kItemVTable = {on_item_method, on_item_get_prop, nullptr, {}};

static void register_item_path(MockServer* srv, const std::string& path) {
    if (srv->item_regs.contains(path)) return;
    g_autoptr(GError) err = nullptr;
    const guint reg = g_dbus_connection_register_object(
        srv->conn, path.c_str(), srv->item_node->interfaces[0], &kItemVTable, srv, nullptr, &err);
    CHECK(reg != 0 && !err);
    srv->item_regs[path] = reg;
}

static bool attrs_match(const std::map<std::string, std::string>& item_attrs,
                        const std::map<std::string, std::string>& query) {
    for (const auto& [k, v] : query) {
        const auto it = item_attrs.find(k);
        if (it == item_attrs.end() || it->second != v) return false;
    }
    return true;
}

static std::map<std::string, std::string> parse_attrs(GVariant* dict) {
    std::map<std::string, std::string> out;
    GVariantIter iter;
    g_variant_iter_init(&iter, dict);
    const gchar* k = nullptr;
    const gchar* v = nullptr;
    while (g_variant_iter_next(&iter, "{&s&s}", &k, &v)) {
        out[k] = v;
    }
    return out;
}

static void on_service_method(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar* method_name,
                              GVariant* params, GDBusMethodInvocation* inv, gpointer user_data) {
    auto* srv = static_cast<MockServer*>(user_data);
    std::scoped_lock lock(srv->state->mutex);
    if (srv->state->deny_secret_service) {
        g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.Secret.Error.IsLocked", "keyring locked");
        return;
    }
    if (std::strcmp(method_name, "OpenSession") == 0) {
        const gchar* alg = nullptr;
        g_autoptr(GVariant) input = nullptr;
        g_variant_get(params, "(&sv)", &alg, &input);
        if (std::strcmp(alg, "plain") != 0) {
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.NotSupported", "plain only");
            return;
        }
        g_dbus_method_invocation_return_value(
            inv, g_variant_new("(vo)", g_variant_new_string(""), "/org/freedesktop/secrets/session/s1"));
        return;
    }
    if (std::strcmp(method_name, "SearchItems") == 0) {
        g_autoptr(GVariant) dict = g_variant_get_child_value(params, 0);
        const auto query = parse_attrs(dict);
        GVariantBuilder unlocked, locked;
        g_variant_builder_init(&unlocked, G_VARIANT_TYPE("ao"));
        g_variant_builder_init(&locked, G_VARIANT_TYPE("ao"));
        for (const auto& [path, item] : srv->state->items) {
            if (attrs_match(item.attrs, query)) {
                g_variant_builder_add(&unlocked, "o", path.c_str());
            }
        }
        g_dbus_method_invocation_return_value(inv, g_variant_new("(aoao)", &unlocked, &locked));
        return;
    }
    if (std::strcmp(method_name, "GetSecrets") == 0) {
        g_autoptr(GVariant) paths = g_variant_get_child_value(params, 0);
        GVariantBuilder out;
        g_variant_builder_init(&out, G_VARIANT_TYPE("a{o(oayays)}"));
        GVariantIter iter;
        g_variant_iter_init(&iter, paths);
        const gchar* path = nullptr;
        while (g_variant_iter_next(&iter, "&o", &path)) {
            const auto it = srv->state->items.find(path);
            if (it != srv->state->items.end()) {
                GVariant* bytes = g_variant_new_fixed_array(
                    G_VARIANT_TYPE_BYTE, it->second.secret.data(), it->second.secret.size(), 1);
                GVariant* empty = g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, "", 0, 1);
                g_variant_builder_add(&out, "{o(o@ay@ays)}", path,
                                      "/org/freedesktop/secrets/session/s1", empty, bytes, "text/plain");
            }
        }
        g_dbus_method_invocation_return_value(inv, g_variant_new("(a{o(oayays)})", &out));
        return;
    }
    if (std::strcmp(method_name, "Unlock") == 0) {
        g_autoptr(GVariant) objs = g_variant_get_child_value(params, 0);
        g_dbus_method_invocation_return_value(inv, g_variant_new("(@aoo)", objs, "/"));
        return;
    }
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", method_name);
}

static GVariant* on_service_get_prop(GDBusConnection*, const gchar*, const gchar*, const gchar*,
                                     const gchar* prop_name, GError**, gpointer) {
    if (std::strcmp(prop_name, "Collections") == 0) {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("ao"));
        g_variant_builder_add(&b, "o", "/org/freedesktop/secrets/aliases/default");
        return g_variant_builder_end(&b);
    }
    return nullptr;
}

static void on_collection_method(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar* method_name,
                                 GVariant* params, GDBusMethodInvocation* inv, gpointer user_data) {
    auto* srv = static_cast<MockServer*>(user_data);
    std::scoped_lock lock(srv->state->mutex);
    if (srv->state->deny_secret_service) {
        g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.Secret.Error.IsLocked", "keyring locked");
        return;
    }
    if (std::strcmp(method_name, "CreateItem") == 0) {
        g_autoptr(GVariant) props = g_variant_get_child_value(params, 0);
        g_autoptr(GVariant) secret_tuple = g_variant_get_child_value(params, 1);
        gboolean replace = FALSE;
        g_variant_get_child(params, 2, "b", &replace);

        MockItem item;
        GVariantIter piter;
        g_variant_iter_init(&piter, props);
        const gchar* pk = nullptr;
        GVariant* pv = nullptr;
        while (g_variant_iter_next(&piter, "{&sv}", &pk, &pv)) {
            if (std::strcmp(pk, "org.freedesktop.Secret.Item.Label") == 0) {
                item.label = g_variant_get_string(pv, nullptr);
            } else if (std::strcmp(pk, "org.freedesktop.Secret.Item.Attributes") == 0) {
                item.attrs = parse_attrs(pv);
            }
            g_variant_unref(pv);
        }

        g_autoptr(GVariant) val_arr = g_variant_get_child_value(secret_tuple, 2);
        gsize n = 0;
        const auto* raw = static_cast<const uint8_t*>(g_variant_get_fixed_array(val_arr, &n, 1));
        item.secret.assign(raw, raw + n);

        std::string target_path;
        if (replace) {
            for (const auto& [path, existing] : srv->state->items) {
                if (existing.attrs == item.attrs) {
                    target_path = path;
                    break;
                }
            }
        }
        if (target_path.empty()) {
            target_path = "/org/freedesktop/secrets/collection/default/i" + std::to_string(srv->state->next_id++);
            register_item_path(srv, target_path);
        }
        srv->state->items[target_path] = std::move(item);
        g_dbus_method_invocation_return_value(inv, g_variant_new("(oo)", target_path.c_str(), "/"));
        return;
    }
    if (std::strcmp(method_name, "SearchItems") == 0) {
        g_autoptr(GVariant) dict = g_variant_get_child_value(params, 0);
        const auto query = parse_attrs(dict);
        GVariantBuilder res;
        g_variant_builder_init(&res, G_VARIANT_TYPE("ao"));
        for (const auto& [path, item] : srv->state->items) {
            if (attrs_match(item.attrs, query)) {
                g_variant_builder_add(&res, "o", path.c_str());
            }
        }
        g_dbus_method_invocation_return_value(inv, g_variant_new("(ao)", &res));
        return;
    }
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", method_name);
}

static GVariant* on_collection_get_prop(GDBusConnection*, const gchar*, const gchar*, const gchar*,
                                        const gchar* prop_name, GError**, gpointer user_data) {
    auto* srv = static_cast<MockServer*>(user_data);
    std::scoped_lock lock(srv->state->mutex);
    if (std::strcmp(prop_name, "Locked") == 0) return g_variant_new_boolean(FALSE);
    if (std::strcmp(prop_name, "Label") == 0) return g_variant_new_string("Default");
    if (std::strcmp(prop_name, "Items") == 0) {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("ao"));
        for (const auto& [path, _] : srv->state->items) {
            g_variant_builder_add(&b, "o", path.c_str());
        }
        return g_variant_builder_end(&b);
    }
    return nullptr;
}

static void on_session_method(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar* method_name,
                              GVariant*, GDBusMethodInvocation* inv, gpointer) {
    if (std::strcmp(method_name, "Close") == 0) {
        g_dbus_method_invocation_return_value(inv, nullptr);
        return;
    }
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", method_name);
}

static void on_kwallet_method(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar* method_name,
                              GVariant* params, GDBusMethodInvocation* inv, gpointer user_data) {
    auto* srv = static_cast<MockServer*>(user_data);
    std::scoped_lock lock(srv->state->mutex);
    if (std::strcmp(method_name, "networkWallet") == 0) {
        g_dbus_method_invocation_return_value(inv, g_variant_new("(s)", "kdewallet"));
        return;
    }
    if (std::strcmp(method_name, "open") == 0) {
        g_dbus_method_invocation_return_value(inv, g_variant_new("(i)", srv->state->deny_kwallet ? -1 : 7));
        return;
    }
    if (std::strcmp(method_name, "hasEntry") == 0) {
        gint32 handle = 0;
        const gchar* folder = nullptr;
        const gchar* key = nullptr;
        const gchar* appid = nullptr;
        g_variant_get(params, "(i&s&s&s)", &handle, &folder, &key, &appid);
        const bool exists = (handle == 7) && srv->state->kwallet_entries.contains(std::string(folder) + "/" + key);
        g_dbus_method_invocation_return_value(inv, g_variant_new("(b)", exists ? TRUE : FALSE));
        return;
    }
    if (std::strcmp(method_name, "readEntry") == 0) {
        gint32 handle = 0;
        const gchar* folder = nullptr;
        const gchar* key = nullptr;
        const gchar* appid = nullptr;
        g_variant_get(params, "(i&s&s&s)", &handle, &folder, &key, &appid);
        const auto it = srv->state->kwallet_entries.find(std::string(folder) + "/" + key);
        const std::vector<uint8_t> empty;
        const auto& data = (it != srv->state->kwallet_entries.end()) ? it->second : empty;
        GVariant* arr = g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, data.data(), data.size(), 1);
        g_dbus_method_invocation_return_value(inv, g_variant_new("(@ay)", arr));
        return;
    }
    if (std::strcmp(method_name, "removeEntry") == 0) {
        gint32 handle = 0;
        const gchar* folder = nullptr;
        const gchar* key = nullptr;
        const gchar* appid = nullptr;
        g_variant_get(params, "(i&s&s&s)", &handle, &folder, &key, &appid);
        srv->state->kwallet_entries.erase(std::string(folder) + "/" + key);
        g_dbus_method_invocation_return_value(inv, g_variant_new("(i)", 0));
        return;
    }
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", method_name);
}

static const GDBusInterfaceVTable kServiceVTable = {on_service_method, on_service_get_prop, nullptr, {}};
static const GDBusInterfaceVTable kCollectionVTable = {on_collection_method, on_collection_get_prop, nullptr, {}};
static const GDBusInterfaceVTable kSessionVTable = {on_session_method, nullptr, nullptr, {}};
static const GDBusInterfaceVTable kKWalletVTable = {on_kwallet_method, nullptr, nullptr, {}};

} // namespace

int main() {
    using namespace native_keychain;

    PrivateDBusDaemon daemon;
    setenv("KDE_SESSION_VERSION", "6", 1);

    MockState state;
    MockServer srv;
    srv.state = &state;

    GMainContext* ctx = g_main_context_new();
    GMainLoop* loop = g_main_loop_new(ctx, FALSE);
    std::atomic<bool> ready{false};

    std::thread bus_thread([&] {
        g_main_context_push_thread_default(ctx);
        g_autoptr(GError) err = nullptr;
        srv.conn = g_dbus_connection_new_for_address_sync(
            daemon.address().c_str(),
            static_cast<GDBusConnectionFlags>(G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                              G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION),
            nullptr, nullptr, &err);
        CHECK(srv.conn && !err);

        GDBusNodeInfo* svc_node = g_dbus_node_info_new_for_xml(kServiceIntrospection, &err);
        CHECK(svc_node && !err);
        GDBusNodeInfo* col_node = g_dbus_node_info_new_for_xml(kCollectionIntrospection, &err);
        CHECK(col_node && !err);
        srv.item_node = g_dbus_node_info_new_for_xml(kItemIntrospection, &err);
        CHECK(srv.item_node && !err);
        GDBusNodeInfo* ses_node = g_dbus_node_info_new_for_xml(kSessionIntrospection, &err);
        CHECK(ses_node && !err);
        GDBusNodeInfo* kw_node = g_dbus_node_info_new_for_xml(kKWalletIntrospection, &err);
        CHECK(kw_node && !err);

        CHECK(g_dbus_connection_register_object(
                  srv.conn, "/org/freedesktop/secrets", svc_node->interfaces[0], &kServiceVTable, &srv, nullptr, &err) != 0);
        CHECK(g_dbus_connection_register_object(
                  srv.conn, "/org/freedesktop/secrets/aliases/default", col_node->interfaces[0], &kCollectionVTable, &srv,
                  nullptr, &err) != 0);
        CHECK(g_dbus_connection_register_object(
                  srv.conn, "/org/freedesktop/secrets/session/s1", ses_node->interfaces[0], &kSessionVTable, &srv, nullptr,
                  &err) != 0);
        CHECK(g_dbus_connection_register_object(
                  srv.conn, "/modules/kwalletd6", kw_node->interfaces[0], &kKWalletVTable, &srv, nullptr, &err) != 0);

        // Pre-seed a v1 plaintext Secret Service record and a legacy KWallet binary record.
        {
            std::scoped_lock lock(state.mutex);
            const std::string pt_path = "/org/freedesktop/secrets/collection/default/legacy_pt";
            register_item_path(&srv, pt_path);
            const std::string pt_secret = "legacy-plaintext-token";
            state.items[pt_path] = MockItem{
                .attrs = {{"user", "legacy-user"}, {"server", "TestApp"}, {"type", "plaintext"}},
                .secret = std::vector<uint8_t>(pt_secret.begin(), pt_secret.end()),
                .label = "legacy-user@TestApp",
            };
            state.kwallet_entries["TestApp/kwallet-user"] = {0xDE, 0xAD, 0x00, 0xBE, 0xEF};
            state.kwallet_entries["TestApp/acct/master-key"] = {0x11, 0x22, 0x33};
        }

        auto request_name = [&](const char* name) {
            g_autoptr(GVariant) res = g_dbus_connection_call_sync(
                srv.conn, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                g_variant_new("(su)", name, guint32{0}), nullptr, G_DBUS_CALL_FLAGS_NONE, 5000, nullptr, &err);
            CHECK(res && !err);
        };
        request_name("org.freedesktop.secrets");
        request_name("org.kde.kwalletd6");

        ready.store(true, std::memory_order_release);
        g_main_loop_run(loop);

        g_dbus_node_info_unref(svc_node);
        g_dbus_node_info_unref(col_node);
        g_dbus_node_info_unref(srv.item_node);
        g_dbus_node_info_unref(ses_node);
        g_dbus_node_info_unref(kw_node);
        g_object_unref(srv.conn);
        g_main_context_pop_thread_default(ctx);
    });

    while (!ready.load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    auto backend = create_native_backend(Options{
        .service = "TestApp",
        .schema_name = "org.qt.keychain",
        .kwallet_legacy_fallback = true,
        .kwallet_skip_suffix = "/master-key",
    });
    CHECK(backend != nullptr);

    // 1. Missing key returns Missing.
    CHECK(backend->read("nonexistent").status == Status::Missing);

    // 2. Write + read arbitrary binary payload containing embedded NUL bytes.
    const std::array<uint8_t, 32> key_bytes = {
        0x00, 0x01, 0x02, 0x03, 0xFE, 0xFF, 0x00, 0x80, 0x42, 0x13, 0x37, 0x00, 0xAA, 0x55, 0x10, 0x20,
        0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x00, 0x7F, 0x99,
    };
    CHECK(backend->write("acct/master-key", std::as_bytes(std::span<const uint8_t>(key_bytes))).has_value());
    {
        const auto got = backend->read("acct/master-key");
        CHECK(got.status == Status::Found);
        CHECK(got.bytes.size() == key_bytes.size());
        CHECK(std::memcmp(got.bytes.data(), key_bytes.data(), key_bytes.size()) == 0);
    }

    // 3. Overwrite existing key.
    const auto updated = SecureBytes::from_string("rotated-master-key-v2");
    CHECK(backend->write("acct/master-key", updated.span()).has_value());
    {
        const auto got = backend->read("acct/master-key");
        CHECK(got.status == Status::Found);
        CHECK(got.bytes == updated);
    }

    // 4. Remove key and verify kwallet_skip_suffix prevents fallback on "/master-key".
    CHECK(backend->remove("acct/master-key").has_value());
    CHECK(backend->read("acct/master-key").status == Status::Missing);

    // 5. Read legacy plaintext record + clear it.
    {
        const auto got = backend->read("legacy-user");
        CHECK(got.status == Status::Found);
        CHECK(got.bytes.as_string_view() == "legacy-plaintext-token");
    }
    CHECK(backend->remove("legacy-user").has_value());
    CHECK(backend->read("legacy-user").status == Status::Missing);

    // 6. Read + remove legacy KWallet binary record via GDBus fallback.
    {
        const auto got = backend->read("kwallet-user");
        CHECK(got.status == Status::Found);
        const std::array<uint8_t, 5> expected = {0xDE, 0xAD, 0x00, 0xBE, 0xEF};
        CHECK(got.bytes.size() == expected.size());
        CHECK(std::memcmp(got.bytes.data(), expected.data(), expected.size()) == 0);
    }
    CHECK(backend->remove("kwallet-user").has_value());
    CHECK(backend->read("kwallet-user").status == Status::Missing);

    // 7. Locked/unavailable Secret Service returns Status::Unavailable (NOT Missing!).
    {
        std::scoped_lock lock(state.mutex);
        state.deny_secret_service = true;
    }
    CHECK(backend->read("acct/master-key").status == Status::Unavailable);
    CHECK(!backend->write("acct/master-key", updated.span()).has_value());

    g_main_loop_quit(loop);
    bus_thread.join();
    g_main_loop_unref(loop);
    g_main_context_unref(ctx);

    std::puts("[PASS] keychain_linux_dbus (live private dbus-daemon + libsecret-1 + KWallet6 GDBus fallback)");
    return 0;
}
