package com.youzeng.icbc;

import android.app.Activity;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CompoundButton;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * 收支分析的折线不读我们换过的响应，继续画银行缓存里的柱子。
 * 这里记下账本每月收/支，在 LineChart.setData 和金额 TextView 上改成账本数。
 */
public final class YouzengIcbcAnalyzeChartHook {

    private static final Pattern YEAR_MONTH = Pattern.compile("^(\\d{4})年(\\d{1,2})月$");
    private static final Pattern MONTH_LABEL = Pattern.compile("(\\d{1,2})月");
    private static final String STORE = "youzeng_analyze.json";
    private static final String[] AMOUNT_IDS = {
            "tv_income_analyze",
            "tv_income_analyze_max",
            "tv_payment_analyze",
            "tv_surplus_value",
            "tv_surplus_overspend",
            "tv_month_surplus",
    };

    private static final Map<Integer, double[]> MONTHS = new HashMap<>();
    private static final Set<Integer> AMOUNT_VIEW_IDS = new HashSet<>();
    private static final ThreadLocal<Boolean> IN_SET_TEXT = new ThreadLocal<>();

    private static volatile boolean chartHooked = false;
    private static volatile boolean textHooked = false;
    private static Context appContext;

    private YouzengIcbcAnalyzeChartHook() {
    }

    public static void install(ClassLoader cl, Context context) {
        if (context == null) {
            appContext = null;
        } else {
            Context app = context.getApplicationContext();
            appContext = app == null ? context : app;
        }
        loadStore();
        hookCharts(cl);
        hookAmountText();
    }

    /** 从已经换成账本数的分析响应里取出每月收/支。 */
    public static void remember(String body) {
        if (body == null || !body.contains("TXSDATE")) {
            return;
        }
        int id = body.indexOf("id=\"data\"");
        if (id < 0) {
            return;
        }
        int cdata = body.indexOf("<![CDATA[", id);
        int end = cdata >= 0 ? body.indexOf("]]>", cdata) : -1;
        if (cdata < 0 || end < 0) {
            return;
        }
        try {
            JSONArray arr = new JSONArray(body.substring(cdata + 9, end));
            Map<Integer, double[]> parsed = new HashMap<>();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject row = arr.optJSONObject(i);
                if (row == null) {
                    continue;
                }
                int ym = yearMonth(row.optString("TXSDATE"));
                if (ym <= 0) {
                    continue;
                }
                parsed.put(ym, new double[]{sumMount(row.optJSONArray("INCOME")), sumMount(row.optJSONArray("PAY"))});
            }
            if (parsed.isEmpty()) {
                return;
            }
            synchronized (MONTHS) {
                MONTHS.clear();
                MONTHS.putAll(parsed);
            }
            saveStore();
            log("remember months=" + parsed.size());
            new Handler(Looper.getMainLooper()).post(new Runnable() {
                @Override
                public void run() {
                    refreshVisibleCharts();
                }
            });
        } catch (Throwable t) {
            log("remember failed: " + t);
        }
    }

    private static void hookCharts(ClassLoader cl) {
        if (chartHooked) {
            return;
        }
        String[] names = {
                "com.github.mikephil.charting.charts.LineChart",
                "com.github.mikephil.bookcharting.charts.LineChart",
        };
        boolean any = false;
        for (String name : names) {
            try {
                Class<?> chartCls = XposedHelpers.findClass(name, cl);
                Method setData = null;
                for (Method method : chartCls.getMethods()) {
                    if ("setData".equals(method.getName()) && method.getParameterTypes().length == 1) {
                        setData = method;
                        break;
                    }
                }
                if (setData == null) {
                    continue;
                }
                XposedBridge.hookMethod(setData, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        rewriteData(param.thisObject, param.args[0]);
                    }

                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        if (!(param.thisObject instanceof View)) {
                            return;
                        }
                        final View chart = (View) param.thisObject;
                        // setData 发生时标题可能还没挂上，等页面出来再改一次。
                        chart.postDelayed(new Runnable() {
                            @Override
                            public void run() {
                                try {
                                    Object data = chart.getClass().getMethod("getData").invoke(chart);
                                    if (rewriteData(chart, data)) {
                                        chart.getClass().getMethod("notifyDataSetChanged").invoke(chart);
                                        chart.invalidate();
                                    }
                                    updateHeaders(chart);
                                } catch (Throwable ignored) {
                                }
                            }
                        }, 400);
                    }
                });
                any = true;
                log("hooked " + name + ".setData");
            } catch (Throwable t) {
                log("chart hook " + name + ": " + t.getClass().getSimpleName());
            }
        }
        chartHooked = any;
    }

    private static void hookAmountText() {
        if (textHooked) {
            return;
        }
        textHooked = true;
        resolveAmountIds();
        try {
            XposedHelpers.findAndHookMethod(TextView.class, "setText", CharSequence.class, TextView.BufferType.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            if (Boolean.TRUE.equals(IN_SET_TEXT.get())) {
                                return;
                            }
                            if (!(param.thisObject instanceof TextView)) {
                                return;
                            }
                            TextView tv = (TextView) param.thisObject;
                            String written = tv.getText() == null ? "" : tv.getText().toString();
                            boolean surplus = written.startsWith("结余") || written.startsWith("超支");
                            if (!surplus && !AMOUNT_VIEW_IDS.contains(tv.getId())) {
                                return;
                            }
                            applyAmountView(tv);
                        }
                    });
        } catch (Throwable t) {
            log("text hook: " + t);
        }
    }

    private static void refreshVisibleCharts() {
        try {
            Class<?> threadCls = Class.forName("android.app.ActivityThread");
            Object thread = threadCls.getMethod("currentActivityThread").invoke(null);
            Field activities = threadCls.getDeclaredField("mActivities");
            activities.setAccessible(true);
            Object raw = activities.get(thread);
            if (!(raw instanceof Map)) {
                return;
            }
            for (Object record : ((Map<?, ?>) raw).values()) {
                Field activityField = record.getClass().getDeclaredField("activity");
                activityField.setAccessible(true);
                Object activity = activityField.get(record);
                if (!(activity instanceof Activity)) {
                    continue;
                }
                View decor = ((Activity) activity).getWindow().getDecorView();
                List<View> charts = new ArrayList<>();
                collectCharts(decor, charts);
                for (View chart : charts) {
                    Object data = chart.getClass().getMethod("getData").invoke(chart);
                    if (rewriteData(chart, data)) {
                        chart.getClass().getMethod("notifyDataSetChanged").invoke(chart);
                        chart.invalidate();
                    }
                    updateHeaders(chart);
                }
            }
        } catch (Throwable t) {
            log("refresh: " + t);
        }
    }

    private static void collectCharts(View view, List<View> out) {
        if (view == null) {
            return;
        }
        String name = view.getClass().getName();
        if (name.endsWith(".LineChart")) {
            out.add(view);
        }
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) {
                collectCharts(group.getChildAt(i), out);
            }
        }
    }

    /** @return 是否改了点 */
    private static boolean rewriteData(Object chart, Object data) {
        if (!(chart instanceof View) || data == null || snapshot().isEmpty()) {
            return false;
        }
        View view = (View) chart;
        if (!isAnalysisPage(view.getRootView())) {
            return false;
        }
        try {
            List<?> sets = dataSets(data);
            if (sets == null || sets.isEmpty()) {
                return false;
            }
            String side = selectedSide(view.getRootView());
            boolean changed = false;
            for (int i = 0; i < sets.size(); i++) {
                Object set = sets.get(i);
                List<?> values = values(set);
                if (values == null || values.size() < 6) {
                    continue;
                }
                int[] yms = monthsForEntries(view, values);
                if (yms == null) {
                    continue;
                }
                boolean expense = isExpenseSet(set, sets.size(), i, side);
                for (int p = 0; p < values.size() && p < yms.length; p++) {
                    double[] amt = lookup(yms[p]);
                    float want = (float) (expense ? amt[1] : amt[0]);
                    Object entry = values.get(p);
                    float now = ((Number) entry.getClass().getMethod("getY").invoke(entry)).floatValue();
                    if (Math.abs(now - want) < 0.05f) {
                        continue;
                    }
                    entry.getClass().getMethod("setY", float.class).invoke(entry, want);
                    changed = true;
                }
            }
            if (changed) {
                log("chart rewritten sets=" + sets.size());
            }
            return changed;
        } catch (Throwable t) {
            log("rewrite: " + t);
            return false;
        }
    }

    private static int[] monthsForEntries(View chart, List<?> values) throws Exception {
        List<Integer> order = xOrder(values);
        String[] labels = axisLabels(chart);
        int endYm = selectedYearMonth(chart.getRootView());
        if (labels != null && labels.length == values.size()) {
            int[] fromLabels = monthsFromLabels(labels, endYm);
            if (fromLabels != null) {
                int[] aligned = new int[values.size()];
                for (int i = 0; i < order.size(); i++) {
                    aligned[order.get(i)] = fromLabels[i];
                }
                return aligned;
            }
        }
        if (endYm <= 0) {
            endYm = newestMonth();
        }
        if (endYm <= 0) {
            return null;
        }
        int count = values.size();
        Map<Integer, double[]> months = snapshot();
        if (count < 6 || count > months.size()) {
            return null;
        }
        int[] window = new int[count];
        for (int i = 0; i < count; i++) {
            window[i] = shiftMonth(endYm, i - (count - 1));
        }
        int[] aligned = new int[count];
        for (int i = 0; i < order.size(); i++) {
            aligned[order.get(i)] = window[i];
        }
        return aligned;
    }

    /** 按 x 从小到大的下标。左边是较早的月份。 */
    private static List<Integer> xOrder(List<?> values) throws Exception {
        List<int[]> pairs = new ArrayList<>();
        for (int i = 0; i < values.size(); i++) {
            float x = ((Number) values.get(i).getClass().getMethod("getX").invoke(values.get(i))).floatValue();
            pairs.add(new int[]{i, Float.floatToIntBits(x)});
        }
        Collections.sort(pairs, new Comparator<int[]>() {
            @Override
            public int compare(int[] a, int[] b) {
                return Float.compare(Float.intBitsToFloat(a[1]), Float.intBitsToFloat(b[1]));
            }
        });
        List<Integer> order = new ArrayList<>();
        for (int[] pair : pairs) {
            order.add(pair[0]);
        }
        return order;
    }

    private static String[] axisLabels(View chart) {
        try {
            Object axis = chart.getClass().getMethod("getXAxis").invoke(chart);
            Object formatter = axis.getClass().getMethod("getValueFormatter").invoke(axis);
            if (formatter == null) {
                return null;
            }
            for (Class<?> cls = formatter.getClass(); cls != null && cls != Object.class; cls = cls.getSuperclass()) {
                for (Field field : cls.getDeclaredFields()) {
                    if (field.getType() != String[].class) {
                        continue;
                    }
                    field.setAccessible(true);
                    String[] labels = (String[]) field.get(formatter);
                    if (labels != null && labels.length >= 6) {
                        return labels;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static int[] monthsFromLabels(String[] labels, int endYm) {
        int[] months = new int[labels.length];
        for (int i = 0; i < labels.length; i++) {
            Matcher matcher = MONTH_LABEL.matcher(labels[i] == null ? "" : labels[i]);
            if (!matcher.find()) {
                return null;
            }
            months[i] = Integer.parseInt(matcher.group(1));
            if (months[i] < 1 || months[i] > 12) {
                return null;
            }
        }
        int year = endYm > 0 ? endYm / 100 : newestMonth() / 100;
        if (year <= 0) {
            return null;
        }
        int prev = 13;
        for (int i = labels.length - 1; i >= 0; i--) {
            if (months[i] > prev) {
                year--;
            }
            prev = months[i];
            months[i] = year * 100 + months[i];
        }
        return months;
    }

    private static boolean isExpenseSet(Object set, int setCount, int index, String side) {
        if (setCount == 1) {
            if ("收入".equals(side)) {
                return false;
            }
            if ("支出".equals(side)) {
                return true;
            }
        }
        try {
            String label = String.valueOf(set.getClass().getMethod("getLabel").invoke(set));
            if (label.contains("支") || label.toLowerCase(Locale.US).contains("pay")) {
                return true;
            }
            if (label.contains("收") || label.toLowerCase(Locale.US).contains("income")) {
                return false;
            }
        } catch (Throwable ignored) {
        }
        try {
            int color = ((Number) set.getClass().getMethod("getColor").invoke(set)).intValue();
            int red = (color >> 16) & 0xff;
            int green = (color >> 8) & 0xff;
            if (green != red) {
                // 这张图里八月那根最高的支出柱是绿色，收入是红色。
                return green > red;
            }
        } catch (Throwable ignored) {
        }
        return index > 0;
    }

    private static String selectedSide(View root) {
        String[] found = new String[1];
        walk(root, new ViewVisitor() {
            @Override
            public void onView(View view) {
                if (!(view instanceof CompoundButton) || !((CompoundButton) view).isChecked()) {
                    return;
                }
                if (!(view instanceof TextView)) {
                    return;
                }
                String text = ((TextView) view).getText() == null ? "" : ((TextView) view).getText().toString().trim();
                if ("全部".equals(text) || "收入".equals(text) || "支出".equals(text)) {
                    found[0] = text;
                }
            }
        });
        return found[0] == null ? "全部" : found[0];
    }

    private static void updateHeaders(View chart) {
        int ym = selectedYearMonth(chart.getRootView());
        if (ym <= 0) {
            ym = newestMonth();
        }
        double[] amt = lookup(ym);
        if (amt == null) {
            return;
        }
        final int yearMonth = ym;
        walk(chart.getRootView(), new ViewVisitor() {
            @Override
            public void onView(View view) {
                if (view instanceof TextView) {
                    applyAmountView((TextView) view, yearMonth, amt);
                }
            }
        });
    }

    private static void applyAmountView(TextView tv) {
        int ym = selectedYearMonth(tv.getRootView());
        if (ym <= 0) {
            ym = newestMonth();
        }
        double[] amt = lookup(ym);
        if (amt == null) {
            return;
        }
        applyAmountView(tv, ym, amt);
    }

    private static void applyAmountView(TextView tv, int ym, double[] amt) {
        String name = entryName(tv);
        String current = tv.getText() == null ? "" : tv.getText().toString();
        String want = null;
        if ("tv_income_analyze".equals(name) || "tv_income_analyze_max".equals(name)) {
            if (current.matches(".*\\d.*") && !current.contains("收入")) {
                want = money(amt[0]);
            }
        } else if ("tv_payment_analyze".equals(name)) {
            if (current.matches(".*\\d.*") && !current.contains("支出")) {
                want = money(amt[1]);
            }
        } else if ("tv_surplus_value".equals(name) || "tv_month_surplus".equals(name)) {
            if (current.matches(".*\\d.*")) {
                want = money(Math.abs(amt[0] - amt[1]));
            }
        } else if ("tv_surplus_overspend".equals(name)) {
            want = amt[0] >= amt[1] ? "结余" : "超支";
        } else if (current.startsWith("结余") || current.startsWith("超支")) {
            if (!isAnalysisPage(tv.getRootView())) {
                return;
            }
            String word = amt[0] >= amt[1] ? "结余" : "超支";
            want = word + " " + money(Math.abs(amt[0] - amt[1]));
        }
        if (want == null || want.equals(current)) {
            return;
        }
        IN_SET_TEXT.set(Boolean.TRUE);
        try {
            tv.setText(want);
        } finally {
            IN_SET_TEXT.set(Boolean.FALSE);
        }
    }

    private static boolean isAnalysisPage(View root) {
        final boolean[] found = new boolean[1];
        walk(root, new ViewVisitor() {
            @Override
            public void onView(View view) {
                if (found[0] || !(view instanceof TextView)) {
                    return;
                }
                CharSequence text = ((TextView) view).getText();
                if (text == null) {
                    return;
                }
                String value = text.toString();
                if (value.contains("月度分析") || value.contains("年度分析") || value.contains("收支对比")) {
                    found[0] = true;
                }
            }
        });
        return found[0];
    }

    private static int selectedYearMonth(View root) {
        final int[] found = new int[1];
        walk(root, new ViewVisitor() {
            @Override
            public void onView(View view) {
                if (found[0] > 0 || !(view instanceof TextView) || view.getVisibility() != View.VISIBLE) {
                    return;
                }
                CharSequence text = ((TextView) view).getText();
                if (text == null) {
                    return;
                }
                Matcher matcher = YEAR_MONTH.matcher(text.toString().trim());
                if (matcher.matches()) {
                    found[0] = Integer.parseInt(matcher.group(1)) * 100 + Integer.parseInt(matcher.group(2));
                }
            }
        });
        return found[0];
    }

    private static List<?> dataSets(Object data) throws Exception {
        Object raw = data.getClass().getMethod("getDataSets").invoke(data);
        if (raw instanceof List) {
            return (List<?>) raw;
        }
        return null;
    }

    private static List<?> values(Object set) throws Exception {
        Method method = null;
        for (String name : new String[]{"getValues", "getYVals"}) {
            try {
                method = set.getClass().getMethod(name);
                break;
            } catch (NoSuchMethodException ignored) {
            }
        }
        if (method == null) {
            return null;
        }
        Object raw = method.invoke(set);
        if (raw instanceof List) {
            return (List<?>) raw;
        }
        return null;
    }

    private static double sumMount(JSONArray items) {
        if (items == null) {
            return 0d;
        }
        double sum = 0d;
        for (int i = 0; i < items.length(); i++) {
            JSONObject item = items.optJSONObject(i);
            if (item == null) {
                continue;
            }
            sum += item.optDouble("MOUNT", 0d);
        }
        return sum;
    }

    private static int yearMonth(String txStart) {
        if (txStart == null || txStart.length() < 6) {
            return 0;
        }
        try {
            return Integer.parseInt(txStart.substring(0, 6));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static int shiftMonth(int ym, int delta) {
        int year = ym / 100;
        int month = ym % 100 - 1 + delta;
        while (month < 0) {
            month += 12;
            year--;
        }
        while (month > 11) {
            month -= 12;
            year++;
        }
        return year * 100 + month + 1;
    }

    private static int newestMonth() {
        int max = 0;
        synchronized (MONTHS) {
            for (Integer ym : MONTHS.keySet()) {
                if (ym > max) {
                    max = ym;
                }
            }
        }
        return max;
    }

    private static double[] lookup(int ym) {
        synchronized (MONTHS) {
            double[] amt = MONTHS.get(ym);
            if (amt == null) {
                return MONTHS.isEmpty() ? null : new double[]{0d, 0d};
            }
            return amt;
        }
    }

    private static Map<Integer, double[]> snapshot() {
        synchronized (MONTHS) {
            return new HashMap<>(MONTHS);
        }
    }

    private static String money(double amount) {
        return String.format(Locale.CHINA, "%,.2f", amount);
    }

    private static void resolveAmountIds() {
        if (appContext == null) {
            return;
        }
        for (String name : AMOUNT_IDS) {
            int id = appContext.getResources().getIdentifier(name, "id", appContext.getPackageName());
            if (id != 0) {
                AMOUNT_VIEW_IDS.add(id);
            }
        }
    }

    private static String entryName(View view) {
        int id = view.getId();
        if (id == View.NO_ID || appContext == null) {
            return "";
        }
        try {
            return appContext.getResources().getResourceEntryName(id);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static void loadStore() {
        if (appContext == null) {
            return;
        }
        File file = new File(appContext.getFilesDir(), STORE);
        if (!file.isFile()) {
            return;
        }
        try {
            byte[] bytes = new byte[(int) file.length()];
            java.io.FileInputStream in = new java.io.FileInputStream(file);
            try {
                int off = 0;
                while (off < bytes.length) {
                    int n = in.read(bytes, off, bytes.length - off);
                    if (n < 0) {
                        break;
                    }
                    off += n;
                }
            } finally {
                in.close();
            }
            JSONObject obj = new JSONObject(new String(bytes, "UTF-8"));
            JSONArray names = obj.names();
            if (names == null) {
                return;
            }
            synchronized (MONTHS) {
                for (int i = 0; i < names.length(); i++) {
                    String key = names.optString(i);
                    JSONArray pair = obj.optJSONArray(key);
                    if (pair == null || pair.length() < 2) {
                        continue;
                    }
                    MONTHS.put(Integer.parseInt(key), new double[]{pair.optDouble(0), pair.optDouble(1)});
                }
            }
        } catch (Throwable t) {
            log("load: " + t);
        }
    }

    private static void saveStore() {
        if (appContext == null) {
            return;
        }
        try {
            JSONObject obj = new JSONObject();
            synchronized (MONTHS) {
                for (Map.Entry<Integer, double[]> entry : MONTHS.entrySet()) {
                    JSONArray pair = new JSONArray();
                    pair.put(entry.getValue()[0]);
                    pair.put(entry.getValue()[1]);
                    obj.put(String.valueOf(entry.getKey()), pair);
                }
            }
            File file = new File(appContext.getFilesDir(), STORE);
            java.io.FileOutputStream out = new java.io.FileOutputStream(file);
            try {
                out.write(obj.toString().getBytes("UTF-8"));
            } finally {
                out.close();
            }
        } catch (Throwable t) {
            log("save: " + t);
        }
    }

    private static void walk(View view, ViewVisitor visitor) {
        if (view == null) {
            return;
        }
        visitor.onView(view);
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) {
                walk(group.getChildAt(i), visitor);
            }
        }
    }

    private interface ViewVisitor {
        void onView(View view);
    }

    private static void log(String msg) {
        XposedBridge.log("[youzeng-icbc] [analyze] " + msg);
    }
}
