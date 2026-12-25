package com.youzeng.cgb;

import android.app.Application;
import android.content.Context;
import android.os.Looper;
import android.util.Log;

import com.youzeng.hook.YouzengForwardClient;

import org.json.JSONObject;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 广发交易明细走 H5 {@code client.rpcNew}，原生入口是 {@code H5RpcPlugin}，
 * 真正发请求的是 {@code RpcInvocationHandler.invoke}。
 * 参数对象是 fastjson，不在子类声明的方法上。这里两处都换成账本数据。
 */
public final class YouzengCgbRpcHook {

    private static final String[] PLUGIN_CLASSES = {
            "com.alipay.mobile.nebulaappproxy.plugin.rpc.H5RpcPlugin",
            "com.mpaas.nebula.plugin.H5RpcPlugin",
    };

    private static final String[] INVOKER_CLASSES = {
            "com.alipay.mobile.common.rpc.RpcInvocationHandler",
            "com.alipay.mobile.common.rpc.RpcInvoker",
    };

    private static final String[] MOCK_OPS = {
            "MS01041", "MS00107", "MP8210", "MS00144",
            "MS00150", "MS01042", "MP8865", "MPTxfr01", "MS00183", "MP8401", "MP8345",
            "MS00145", "MS00146", "MS00147", "MS00148", "MS00152", "MS00639",
            "MS00090",
            "MP8008", "MP8007",
    };

    private static final Set<Class<?>> HOOKED = ConcurrentHashMap.newKeySet();
    private static volatile boolean loadClassHooked = false;
    /** invoke 的参数里有代理本身，toString 会再次进 invoke。重入时直接放行。 */
    private static final ThreadLocal<Boolean> IN_REWRITE = new ThreadLocal<>();
    private static final ThreadLocal<Boolean> IN_PLUGIN = new ThreadLocal<>();

    private static final XC_MethodHook PLUGIN_HOOK = new XC_MethodHook() {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            rewritePlugin(param);
        }
    };

    private static final XC_MethodHook INVOKER_HOOK = new XC_MethodHook() {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            rewriteInvoker(param);
        }
    };

    private YouzengCgbRpcHook() {
    }

    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        YouzengForwardClient.prefetchIgnoreList();
        final ClassLoader base = lpparam.classLoader;
        XposedHelpers.findAndHookMethod(Application.class, "attach", Context.class, new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                tryInstall(base);
                Object app = param.thisObject;
                if (app instanceof Context) {
                    tryInstall(((Context) app).getClassLoader());
                }
            }
        });
        hookLoadClass();
        tryInstall(base);
    }

    private static void hookLoadClass() {
        if (loadClassHooked) {
            return;
        }
        try {
            XposedHelpers.findAndHookMethod(
                    ClassLoader.class,
                    "loadClass",
                    String.class,
                    boolean.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object loaded = param.getResult();
                            if (loaded instanceof Class) {
                                consider((Class<?>) loaded);
                            }
                        }
                    });
            loadClassHooked = true;
        } catch (Throwable t) {
            log("[-] cgb loadClass hook: " + t);
        }
    }

    private static void tryInstall(ClassLoader cl) {
        if (cl == null) {
            return;
        }
        for (String name : PLUGIN_CLASSES) {
            consider(XposedHelpers.findClassIfExists(name, cl));
        }
        for (String name : INVOKER_CLASSES) {
            consider(XposedHelpers.findClassIfExists(name, cl));
        }
    }

    private static void consider(Class<?> type) {
        if (type == null) {
            return;
        }
        String name = type.getName();
        if (name.endsWith("H5RpcPlugin")) {
            hookPluginHierarchy(type);
            return;
        }
        if (name.endsWith("RpcInvocationHandler") || name.endsWith("RpcInvoker")) {
            hookInvoker(type);
        }
    }

    private static void hookPluginHierarchy(Class<?> plugin) {
        Class<?> type = plugin;
        while (type != null) {
            String name = type.getName();
            if (name.startsWith("java.") || name.startsWith("android.")) {
                break;
            }
            if (HOOKED.add(type)) {
                int hooked = 0;
                for (Method method : type.getDeclaredMethods()) {
                    if (!isPluginMethod(method)) {
                        continue;
                    }
                    try {
                        XposedBridge.hookMethod(method, PLUGIN_HOOK);
                        hooked++;
                    } catch (Throwable t) {
                        log("[-] cgb hook " + type.getSimpleName() + "." + method.getName() + ": " + t);
                    }
                }
                log("[+] cgb rpc class " + name + " methods=" + hooked);
            }
            type = type.getSuperclass();
        }
    }

    private static boolean isPluginMethod(Method method) {
        if (method.getParameterTypes().length == 0) {
            return false;
        }
        String name = method.getName().toLowerCase();
        if (name.contains("rpc") || name.contains("handle") || name.contains("event")) {
            return true;
        }
        for (Class<?> param : method.getParameterTypes()) {
            String paramName = param.getName();
            if (paramName.contains("Event") || paramName.contains("Bridge") || paramName.contains("JSON")) {
                return true;
            }
        }
        return false;
    }

    private static void hookInvoker(Class<?> type) {
        if (!HOOKED.add(type)) {
            return;
        }
        int hooked = 0;
        for (Method method : type.getDeclaredMethods()) {
            if (!"invoke".equals(method.getName()) || method.getParameterTypes().length == 0) {
                continue;
            }
            try {
                XposedBridge.hookMethod(method, INVOKER_HOOK);
                hooked++;
            } catch (Throwable t) {
                log("[-] cgb hook " + type.getSimpleName() + ".invoke: " + t);
            }
        }
        log("[+] cgb rpc invoker " + type.getName() + " methods=" + hooked);
    }

    private static void rewritePlugin(XC_MethodHook.MethodHookParam param) {
        if (Boolean.TRUE.equals(IN_PLUGIN.get())) {
            return;
        }
        IN_PLUGIN.set(Boolean.TRUE);
        try {
            rewritePluginLocked(param);
        } finally {
            IN_PLUGIN.remove();
        }
    }

    private static void rewritePluginLocked(XC_MethodHook.MethodHookParam param) {
        String op = "";
        String request = "";
        Object bridge = null;
        Object[] args = param.args;
        if (args == null) {
            return;
        }
        for (Object arg : args) {
            if (arg == null) {
                continue;
            }
            String found = operationOf(arg);
            if (isMockOp(found)) {
                op = found;
                request = requestOf(arg);
            }
            String className = arg.getClass().getName();
            if (className.contains("H5BridgeContext") || className.contains("BridgeContext")) {
                bridge = arg;
            }
        }
        if (!isMockOp(op) || bridge == null) {
            return;
        }
        String body = mockBody(op, request);
        if (body == null) {
            return;
        }
        try {
            JSONObject sent = new JSONObject();
            sent.put("resData", new JSONObject(body));
            if (!sendBridgeResult(bridge, sent)) {
                log("[-] cgb sendBridgeResult missing op=" + op);
                return;
            }
            if (param.method instanceof Method && ((Method) param.method).getReturnType() == boolean.class) {
                param.setResult(true);
            } else {
                param.setResult(null);
            }
            log("[+] cgb replace plugin op=" + op + " bytes=" + body.length());
        } catch (Throwable t) {
            log("[-] cgb replace plugin op=" + op + ": " + t);
        }
    }

    private static void rewriteInvoker(XC_MethodHook.MethodHookParam param) {
        if (Boolean.TRUE.equals(IN_REWRITE.get())) {
            return;
        }
        IN_REWRITE.set(Boolean.TRUE);
        try {
            rewriteInvokerLocked(param);
        } finally {
            IN_REWRITE.remove();
        }
    }

    private static void rewriteInvokerLocked(XC_MethodHook.MethodHookParam param) {
        Object[] args = param.args;
        Method rpcMethod = findMethodArg(args);
        Object[] rpcArgs = findArrayArg(args);
        StringBuilder seen = new StringBuilder();
        appendValue(seen, rpcMethod);
        appendValue(seen, rpcArgs);
        String op = operationOfMethod(rpcMethod);
        if (!isMockOp(op)) {
            op = operationOfValues(rpcArgs);
        }
        if (!isMockOp(op)) {
            op = operationOfValues(args);
        }
        if (!isMockOp(op)) {
            op = mockOpIn(seen.toString());
        }
        if (!isMockOp(op)) {
            String blob = seen.toString();
            if (blob.contains("com.ifp.") || blob.contains("MS00") || blob.contains("MP8") || blob.contains("MPTx")) {
                Log.i("youzeng", "[cgb] skip " + clip(blob));
            }
            return;
        }
        String request = requestText(rpcArgs);
        if (request.isEmpty()) {
            request = requestText(args);
        }
        if (request.isEmpty()) {
            request = longestJson(seen.toString());
        }
        String body = mockBody(op, request);
        if (body == null) {
            return;
        }
        Class<?> ret = rpcMethod == null ? String.class : rpcMethod.getReturnType();
        Object value = adaptReturn(body, ret);
        if (value == null && ret != void.class) {
            log("[-] cgb invoker return " + ret.getName() + " op=" + op);
            return;
        }
        param.setResult(value);
        String rpcName = rpcMethod == null ? "?" : rpcMethod.getName();
        log("[+] cgb replace invoker op=" + op + " rpc=" + rpcName + " ret=" + ret.getName() + " bytes=" + body.length());
    }

    private static String mockBody(String op, String request) {
        JSONObject fw = forwardOffMain(op, request);
        if (fw == null) {
            return null;
        }
        if (!"replace".equals(fw.optString("action"))) {
            log("[cgb] passthrough op=" + op + " err=" + fw.optString("error"));
            return null;
        }
        String body = fw.optString("body", "");
        if (body.isEmpty()) {
            log("[-] cgb empty body op=" + op);
            return null;
        }
        return body;
    }

    /** H5 插件在主线程取数，HttpURLConnection 会直接被系统拒绝。挪到后台再等结果。 */
    private static JSONObject forwardOffMain(String op, String request) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            return YouzengForwardClient.forward("cgb", "h5://rpc", op, request, "", "");
        }
        AtomicReference<JSONObject> ref = new AtomicReference<>();
        CountDownLatch latch = new CountDownLatch(1);
        Thread worker = new Thread(() -> {
            try {
                ref.set(YouzengForwardClient.forward("cgb", "h5://rpc", op, request, "", ""));
            } catch (Throwable t) {
                Log.i("youzeng", "[cgb] forward " + op + " " + t);
            } finally {
                latch.countDown();
            }
        }, "youzeng-cgb");
        worker.start();
        try {
            if (!latch.await(3500, TimeUnit.MILLISECONDS)) {
                Log.i("youzeng", "[cgb] forward timeout op=" + op);
                return null;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
        return ref.get();
    }

    private static boolean isMockOp(String op) {
        if (op == null || op.isEmpty()) {
            return false;
        }
        for (String code : MOCK_OPS) {
            if (code.equals(op)) {
                return true;
            }
        }
        return false;
    }

    private static String operationOf(Object arg) {
        if (arg == null) {
            return "";
        }
        if (arg instanceof String) {
            return mockOpIn((String) arg);
        }
        Object json = arg;
        try {
            Method getParam = arg.getClass().getMethod("getParam");
            Object param = getParam.invoke(arg);
            if (param != null) {
                json = param;
            }
        } catch (Throwable ignored) {
        }
        String op = readString(json, "operationType");
        if (op.startsWith("com.ifp.")) {
            op = op.substring("com.ifp.".length());
        }
        if (isMockOp(op)) {
            return op;
        }
        return mockOpIn(String.valueOf(json));
    }

    private static String operationOfMethod(Method method) {
        if (method == null) {
            return "";
        }
        String named = mockOpIn(method.getName());
        if (isMockOp(named)) {
            return named;
        }
        try {
            for (java.lang.annotation.Annotation annotation : method.getAnnotations()) {
                try {
                    Method value = annotation.annotationType().getMethod("value");
                    Object raw = value.invoke(annotation);
                    if (raw instanceof String) {
                        String op = mockOpIn((String) raw);
                        if (isMockOp(op)) {
                            return op;
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    private static void appendValue(StringBuilder out, Object value) {
        appendValue(out, value, 0);
    }

    private static void appendValue(StringBuilder out, Object value, int depth) {
        if (value == null || depth > 3 || out.length() > 8000) {
            return;
        }
        if (value instanceof String || value instanceof CharSequence) {
            out.append(value).append('\n');
            return;
        }
        if (value instanceof byte[]) {
            out.append(new String((byte[]) value, StandardCharsets.UTF_8)).append('\n');
            return;
        }
        if (value instanceof Object[]) {
            for (Object item : (Object[]) value) {
                appendValue(out, item, depth + 1);
            }
            return;
        }
        if (value instanceof Method) {
            Method method = (Method) value;
            out.append(method.getDeclaringClass().getName()).append('#').append(method.getName()).append('\n');
            appendAnnotations(out, method.getAnnotations());
            appendAnnotations(out, method.getDeclaredAnnotations());
            return;
        }
        Class<?> type = value.getClass();
        if (java.lang.reflect.Proxy.isProxyClass(type)) {
            return;
        }
        String className = type.getName();
        if (className.contains("JSON") || className.contains("json")) {
            try {
                Method toJson = type.getMethod("toJSONString");
                Object text = toJson.invoke(value);
                if (text instanceof String) {
                    out.append((String) text).append('\n');
                    return;
                }
            } catch (Throwable ignored) {
            }
        }
        out.append(className).append('\n');
    }

    private static void appendAnnotations(StringBuilder out, java.lang.annotation.Annotation[] annotations) {
        if (annotations == null) {
            return;
        }
        for (java.lang.annotation.Annotation annotation : annotations) {
            out.append(String.valueOf(annotation)).append('\n');
            for (Method member : annotation.annotationType().getDeclaredMethods()) {
                if (member.getParameterTypes().length != 0) {
                    continue;
                }
                try {
                    Object raw = member.invoke(annotation);
                    if (raw instanceof String) {
                        out.append((String) raw).append('\n');
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static String longestJson(String text) {
        String best = "";
        int start = 0;
        while (start < text.length()) {
            int nl = text.indexOf('\n', start);
            if (nl < 0) {
                nl = text.length();
            }
            String line = text.substring(start, nl).trim();
            if ((line.startsWith("{") || line.startsWith("[")) && line.length() > best.length()) {
                best = line;
            }
            start = nl + 1;
        }
        return best;
    }

    private static String clip(String text) {
        String flat = text.replace('\n', ' ');
        return flat.length() > 420 ? flat.substring(0, 420) : flat;
    }

    private static String operationOfValues(Object[] values) {
        if (values == null) {
            return "";
        }
        for (Object value : values) {
            if (value instanceof String) {
                String op = mockOpIn((String) value);
                if (isMockOp(op)) {
                    return op;
                }
            }
        }
        return "";
    }

    private static String mockOpIn(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String trimmed = text.trim();
        if (trimmed.startsWith("com.ifp.")) {
            trimmed = trimmed.substring("com.ifp.".length());
        }
        if (isMockOp(trimmed)) {
            return trimmed;
        }
        for (String code : MOCK_OPS) {
            if (text.contains("com.ifp." + code) || text.contains("\"" + code + "\"")
                    || text.contains("'" + code + "'") || containsOpToken(text, code)) {
                return code;
            }
        }
        return "";
    }

    private static boolean containsOpToken(String text, String code) {
        int from = 0;
        while (from < text.length()) {
            int at = text.indexOf(code, from);
            if (at < 0) {
                return false;
            }
            boolean left = at == 0 || !isOpChar(text.charAt(at - 1));
            int end = at + code.length();
            boolean right = end >= text.length() || !isOpChar(text.charAt(end));
            if (left && right) {
                return true;
            }
            from = at + code.length();
        }
        return false;
    }

    private static boolean isOpChar(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    private static String requestOf(Object arg) {
        Object json = arg;
        try {
            Method getParam = arg.getClass().getMethod("getParam");
            Object param = getParam.invoke(arg);
            if (param != null) {
                json = param;
            }
        } catch (Throwable ignored) {
        }
        if (json instanceof JSONObject) {
            return json.toString();
        }
        if (json instanceof String) {
            return (String) json;
        }
        try {
            Method toJson = json.getClass().getMethod("toJSONString");
            Object text = toJson.invoke(json);
            if (text instanceof String && !((String) text).isEmpty()) {
                return (String) text;
            }
        } catch (Throwable ignored) {
        }
        String text = String.valueOf(json);
        return text.startsWith("{") || text.startsWith("[") ? text : "";
    }

    private static String requestText(Object[] values) {
        if (values == null) {
            return "";
        }
        String best = "";
        for (Object value : values) {
            if (!(value instanceof String)) {
                continue;
            }
            String text = (String) value;
            if (text.contains("_requestBody") || text.contains("requestData") || text.contains("qryType")) {
                if (text.length() > best.length()) {
                    best = text;
                }
            }
        }
        if (!best.isEmpty()) {
            return best;
        }
        for (Object value : values) {
            if (!(value instanceof String)) {
                continue;
            }
            String text = ((String) value).trim();
            if ((text.startsWith("{") || text.startsWith("[")) && text.length() > best.length()) {
                best = text;
            }
        }
        return best;
    }

    private static String readString(Object json, String key) {
        if (json instanceof JSONObject) {
            return ((JSONObject) json).optString(key, "");
        }
        if (json instanceof String) {
            String text = (String) json;
            if (!text.contains(key)) {
                return "";
            }
            try {
                return new JSONObject(text).optString(key, "");
            } catch (Throwable ignored) {
                return "";
            }
        }
        try {
            Method getString = json.getClass().getMethod("getString", String.class);
            Object value = getString.invoke(json, key);
            return value == null ? "" : String.valueOf(value);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static Method findMethodArg(Object[] args) {
        if (args == null) {
            return null;
        }
        for (Object arg : args) {
            if (arg instanceof Method) {
                return (Method) arg;
            }
        }
        return null;
    }

    private static Object[] findArrayArg(Object[] args) {
        if (args == null) {
            return null;
        }
        for (Object arg : args) {
            if (arg instanceof Object[]) {
                return (Object[]) arg;
            }
        }
        return null;
    }

    private static Object adaptReturn(String json, Class<?> type) {
        if (type == void.class) {
            return null;
        }
        if (type == String.class || type == CharSequence.class || type == Object.class) {
            return json;
        }
        if (type == byte[].class) {
            return json.getBytes(StandardCharsets.UTF_8);
        }
        return adaptJson(json, type);
    }

    private static boolean sendBridgeResult(Object bridge, JSONObject sent) {
        String text = sent.toString();
        if (sendBridgeResult(bridge, text, false)) {
            return true;
        }
        return sendBridgeResult(bridge, text, true);
    }

    private static boolean sendBridgeResult(Object bridge, String text, boolean stringParam) {
        Class<?> type = bridge.getClass();
        while (type != null) {
            for (Method method : type.getDeclaredMethods()) {
                if (!"sendBridgeResult".equals(method.getName())) {
                    continue;
                }
                Class<?>[] params = method.getParameterTypes();
                if (params.length != 1) {
                    continue;
                }
                boolean isString = params[0] == String.class || params[0] == CharSequence.class;
                if (isString != stringParam) {
                    continue;
                }
                Object payload = adaptJson(text, params[0]);
                if (payload == null) {
                    continue;
                }
                try {
                    method.setAccessible(true);
                    method.invoke(bridge, payload);
                    return true;
                } catch (Throwable t) {
                    log("[-] cgb sendBridgeResult: " + t);
                }
            }
            type = type.getSuperclass();
        }
        return false;
    }

    private static Object adaptJson(String json, Class<?> type) {
        if (type == String.class || type == CharSequence.class) {
            return json;
        }
        if (JSONObject.class.isAssignableFrom(type)) {
            try {
                return new JSONObject(json);
            } catch (Throwable ignored) {
                return null;
            }
        }
        try {
            return type.getDeclaredConstructor(String.class).newInstance(json);
        } catch (Throwable ignored) {
        }
        try {
            Class<?> fastjson = Class.forName("com.alibaba.fastjson.JSON", false, type.getClassLoader());
            Method parse = fastjson.getMethod("parseObject", String.class, Class.class);
            return parse.invoke(null, json, type);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void log(String message) {
        Log.i("youzeng", message);
        XposedBridge.log("youzeng: " + message);
    }
}
