package com.youzeng.icbc;

import android.app.Activity;
import android.content.Context;
import android.graphics.Bitmap;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.ValueCallback;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.CompoundButton;
import android.widget.TextView;

import com.youzeng.hook.YouzengForwardClient;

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
import java.util.WeakHashMap;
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
    /** 每月分类合计，JSON：{"in":{"他人转入":1},"out":{}}。页面饼图用，不进 TYPE。 */
    private static final Map<Integer, String> CATS = new HashMap<>();
    private static final String SOURCE = "youzeng_analyze_src.json";
    private static volatile long lastRefreshAt = 0L;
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
        hookWebView();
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
            Map<Integer, String> cats = new HashMap<>();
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
                JSONObject cat = row.optJSONObject("YZCAT");
                if (cat != null) {
                    cats.put(ym, cat.toString());
                }
            }
            if (parsed.isEmpty()) {
                return;
            }
            synchronized (MONTHS) {
                MONTHS.clear();
                MONTHS.putAll(parsed);
                CATS.clear();
                CATS.putAll(cats);
            }
            saveStore();
            double[] nov = parsed.get(202611);
            log("remember months=" + parsed.size() + " cats=" + cats.size()
                    + " nov=" + (nov == null ? "none" : nov[0] + "/" + nov[1]));
            pushMonthsToWebViews();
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

    /** 留下银行原始分析报文，页面之后不再请求时也能按当前账本重算。 */
    public static void rememberSource(String url, String req, String rsp) {
        if (appContext == null || rsp == null || !rsp.contains("TXSDATE")) {
            return;
        }
        try {
            JSONObject obj = new JSONObject();
            obj.put("url", url == null ? "" : url);
            obj.put("req", req == null ? "" : req);
            obj.put("rsp", rsp);
            writeFile(new File(appContext.getFilesDir(), SOURCE), obj.toString());
        } catch (Throwable t) {
            log("source: " + t);
        }
    }

    private static void refreshAsync() {
        long now = System.currentTimeMillis();
        if (now - lastRefreshAt < 5000L || appContext == null) {
            return;
        }
        lastRefreshAt = now;
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File file = new File(appContext.getFilesDir(), SOURCE);
                    if (!file.isFile()) {
                        return;
                    }
                    JSONObject src = new JSONObject(readFile(file));
                    JSONObject fw = YouzengForwardClient.forward(
                            "icbc", src.optString("url"), "", src.optString("req"), src.optString("rsp"), "");
                    if (!"replace".equals(fw.optString("action"))) {
                        return;
                    }
                    String body = fw.optString("body", "");
                    if (!body.isEmpty()) {
                        remember(body);
                    }
                } catch (Throwable t) {
                    log("refresh: " + t);
                }
            }
        }, "youzeng-analyze-refresh").start();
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
                            boolean money = written.matches("[\\d,]+\\.\\d{2}");
                            if (!surplus && !money && !AMOUNT_VIEW_IDS.contains(tv.getId())) {
                                return;
                            }
                            if ((surplus || money) && !isAnalysisPage(tv.getRootView())
                                    && !AMOUNT_VIEW_IDS.contains(tv.getId())) {
                                return;
                            }
                            applyAmountView(tv);
                            if (written.contains("月度分析") || written.contains("收支分析")
                                    || YEAR_MONTH.matcher(written.trim()).matches()) {
                                tv.post(new Runnable() {
                                    @Override
                                    public void run() {
                                        refreshVisibleCharts();
                                    }
                                });
                            }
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
                log("rewrite skip empty sets");
                return false;
            }
            String side = selectedSide(view.getRootView());
            boolean changed = false;
            for (int i = 0; i < sets.size(); i++) {
                Object set = sets.get(i);
                List<?> values = values(set);
                if (values == null || values.size() < 6) {
                    log("rewrite skip points=" + (values == null ? -1 : values.size()));
                    continue;
                }
                int[] yms = monthsForEntries(view, values);
                if (yms == null) {
                    log("rewrite skip no months points=" + values.size());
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
        } else if (current.matches("[\\d,]+\\.\\d{2}") && isAnalysisPage(tv.getRootView())) {
            String around = nearbyLabel(tv);
            if (around.contains("收入")) {
                want = money(amt[0]);
            } else if (around.contains("支出")) {
                want = money(amt[1]);
            } else if (around.contains("结余") || around.contains("超支")) {
                want = money(Math.abs(amt[0] - amt[1]));
            }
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
                if (value.contains("月度分析") || value.contains("年度分析")
                        || value.contains("收支对比") || value.contains("收支分析")
                        || value.contains("分类排行")) {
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

    /** 金额旁边的「收入 / 支出 / 结余」文案。新版页头的 id 和旧布局不一样。 */
    private static String nearbyLabel(TextView tv) {
        StringBuilder sb = new StringBuilder();
        appendSiblingText(tv.getParent(), sb);
        if (sb.length() == 0 && tv.getParent() != null) {
            appendSiblingText(tv.getParent().getParent(), sb);
        }
        return sb.toString();
    }

    private static void appendSiblingText(Object parent, StringBuilder sb) {
        if (!(parent instanceof ViewGroup)) {
            return;
        }
        ViewGroup group = (ViewGroup) parent;
        for (int i = 0; i < group.getChildCount(); i++) {
            View child = group.getChildAt(i);
            if (child instanceof TextView) {
                CharSequence text = ((TextView) child).getText();
                if (text != null) {
                    sb.append(text);
                }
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
                    if (key.startsWith("c")) {
                        JSONObject cat = obj.optJSONObject(key);
                        if (cat != null && key.length() > 1) {
                            CATS.put(Integer.parseInt(key.substring(1)), cat.toString());
                        }
                        continue;
                    }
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
                for (Map.Entry<Integer, String> entry : CATS.entrySet()) {
                    obj.put("c" + entry.getKey(), new JSONObject(entry.getValue()));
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

    private static volatile boolean webHooked = false;
    private static volatile long lastProbeAt = 0L;
    /** 先藏起 WebView，脚本把账本数写完再显示，避免先闪银行原数。 */
    private static final WeakHashMap<WebView, Long> CONCEALED = new WeakHashMap<>();

    /** 收支分析整页是 WebView，折线和页头不走 LineChart / TextView。 */
    private static void hookWebView() {
        if (webHooked) {
            return;
        }
        webHooked = true;
        try {
            XposedHelpers.findAndHookMethod(WebView.class, "loadUrl", String.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    String url = (String) param.args[0];
                    if (url != null && url.contains("TXSDATE")) {
                        param.args[0] = patchAnalyzePayload(url);
                    }
                }
            });
        } catch (Throwable t) {
            log("webview loadUrl: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(WebView.class, "evaluateJavascript", String.class, ValueCallback.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            String script = (String) param.args[0];
                            if (script == null || script.contains("__yzMonths") || script.contains("__youzeng")) {
                                return;
                            }
                            if (script.contains("TXSDATE")) {
                                param.args[0] = patchAnalyzePayload(script);
                            }
                        }
                    });
        } catch (Throwable t) {
            log("webview eval: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(WebView.class, "setWebViewClient", WebViewClient.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object client = param.args[0];
                    if (client == null) {
                        return;
                    }
                    hookPage(client.getClass());
                    if (param.thisObject instanceof WebView) {
                        scheduleInject((WebView) param.thisObject);
                    }
                }
            });
        } catch (Throwable t) {
            log("webview client: " + t);
        }
        hookBasePageCallback("onPageFinished", WebView.class, String.class);
        hookBasePageCallback("onPageStarted", WebView.class, String.class, Bitmap.class);
    }

    private static void hookBasePageCallback(String method, Class<?>... params) {
        try {
            Object[] args = new Object[params.length + 1];
            System.arraycopy(params, 0, args, 0, params.length);
            args[params.length] = new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (!(param.args[0] instanceof WebView)) {
                        return;
                    }
                    WebView web = (WebView) param.args[0];
                    if ("onPageStarted".equals(method)) {
                        String url = param.args.length > 1 && param.args[1] instanceof String
                                ? (String) param.args[1] : "";
                        concealIfNeeded(web, url);
                    }
                    scheduleInject(web);
                }
            };
            XposedHelpers.findAndHookMethod(WebViewClient.class, method, args);
        } catch (Throwable t) {
            log("webview base " + method + ": " + t);
        }
    }

    private static void scheduleInject(final WebView web) {
        long[] delays = new long[]{0L, 400L, 1200L, 2500L};
        for (final long delay : delays) {
            web.postDelayed(new Runnable() {
                @Override
                public void run() {
                    injectWeb(web);
                }
            }, delay);
        }
    }

    private static final Set<String> HOOKED_CLIENTS = new HashSet<>();

    private static void hookPage(Class<?> clientCls) {
        String name = clientCls.getName();
        synchronized (HOOKED_CLIENTS) {
            if (!HOOKED_CLIENTS.add(name)) {
                return;
            }
        }
        for (final String method : new String[]{"onPageStarted", "onPageFinished"}) {
            try {
                XposedBridge.hookAllMethods(clientCls, method, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        if (!(param.args[0] instanceof WebView)) {
                            return;
                        }
                        final WebView web = (WebView) param.args[0];
                        if ("onPageStarted".equals(method) && param.args.length > 1 && param.args[1] instanceof String) {
                            concealIfNeeded(web, (String) param.args[1]);
                        }
                        web.post(new Runnable() {
                            @Override
                            public void run() {
                                injectWeb(web);
                            }
                        });
                    }
                });
            } catch (Throwable t) {
                log("webview " + method + ": " + t);
            }
        }
        log("webview client hooked " + name);
    }

    private static boolean shouldConceal(WebView web, String url) {
        String u = url == null ? "" : url.toLowerCase(Locale.US);
        if (u.startsWith("about:") || u.startsWith("javascript:") || u.startsWith("data:")) {
            return false;
        }
        try {
            String title = web.getTitle();
            if (title != null && (title.contains("收支") || title.contains("分析"))) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        if (u.contains("analy") || u.contains("mydetail") || u.contains("account")
                || u.contains("income") || u.contains("report")) {
            return true;
        }
        android.content.Context ctx = web.getContext();
        while (ctx instanceof android.content.ContextWrapper) {
            if (ctx.getClass().getName().contains("ICBCWebView")) {
                return true;
            }
            if (ctx instanceof Activity) {
                break;
            }
            ctx = ((android.content.ContextWrapper) ctx).getBaseContext();
        }
        return false;
    }

    private static void concealIfNeeded(final WebView web, String url) {
        if (!shouldConceal(web, url)) {
            return;
        }
        synchronized (CONCEALED) {
            if (CONCEALED.containsKey(web)) {
                return;
            }
            CONCEALED.put(web, System.currentTimeMillis());
        }
        web.setVisibility(View.INVISIBLE);
        web.postDelayed(new Runnable() {
            @Override
            public void run() {
                web.setVisibility(View.VISIBLE);
                synchronized (CONCEALED) {
                    CONCEALED.remove(web);
                }
            }
        }, 900L);
    }

    private static void revealIfReady(WebView web, String value) {
        if (value == null || value.contains("wait")) {
            return;
        }
        web.setVisibility(View.VISIBLE);
        synchronized (CONCEALED) {
            CONCEALED.remove(web);
        }
    }

    private static void injectWeb(WebView web) {
        refreshAsync();
        String script = "(function(){window.__yzMonths=" + monthsJson()
                + ";window.__yzCats=" + catsJson() + ";" + WEB_JS
                + "return (document.body&&document.body.innerText.indexOf('收支分析')>=0)?'analysis'"
                + ":((document.body&&document.body.innerText.length>30)?'other':'wait');})();";
        web.evaluateJavascript(script, new ValueCallback<String>() {
            @Override
            public void onReceiveValue(String value) {
                revealIfReady(web, value);
            }
        });
        long now = System.currentTimeMillis();
        if (now - lastProbeAt < 1500L) {
            return;
        }
        lastProbeAt = now;
        web.evaluateJavascript(
                "(function(){var t=document.body?document.body.innerText:'';"
                        + "return JSON.stringify({yz:!!window.__youzeng,err:window.__yzErr||'',len:t.length,"
                        + "old:t.indexOf('3,216.47')>=0,nov:t.indexOf('18,645.00')>=0,head:t.slice(0,80)});})()",
                new ValueCallback<String>() {
                    @Override
                    public void onReceiveValue(String value) {
                        log("wv probe " + value);
                    }
                });
    }

    private static void pushMonthsToWebViews() {
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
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
                        List<View> webs = new ArrayList<>();
                        collectWeb((View) ((Activity) activity).getWindow().getDecorView(), webs);
                        for (View web : webs) {
                            injectWeb((WebView) web);
                        }
                    }
                } catch (Throwable t) {
                    log("webview push: " + t);
                }
            }
        });
    }

    private static void collectWeb(View view, List<View> out) {
        if (view instanceof WebView) {
            out.add(view);
        }
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) {
                collectWeb(group.getChildAt(i), out);
            }
        }
    }

    private static String monthsJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        boolean first = true;
        synchronized (MONTHS) {
            for (Map.Entry<Integer, double[]> entry : MONTHS.entrySet()) {
                if (!first) {
                    sb.append(",");
                }
                first = false;
                double[] amt = entry.getValue();
                sb.append("\"").append(entry.getKey()).append("\":[")
                        .append(amt[0]).append(",").append(amt[1]).append("]");
            }
        }
        sb.append("}");
        return sb.toString();
    }

    private static String catsJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        boolean first = true;
        synchronized (MONTHS) {
            for (Map.Entry<Integer, String> entry : CATS.entrySet()) {
                if (entry.getValue() == null || entry.getValue().isEmpty()) {
                    continue;
                }
                if (!first) {
                    sb.append(",");
                }
                first = false;
                sb.append("\"").append(entry.getKey()).append("\":").append(entry.getValue());
            }
        }
        sb.append("}");
        return sb.toString();
    }

    private static void writeFile(File file, String text) throws Throwable {
        java.io.FileOutputStream out = new java.io.FileOutputStream(file);
        try {
            out.write(text.getBytes("UTF-8"));
        } finally {
            out.close();
        }
    }

    private static String readFile(File file) throws Throwable {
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
        return new String(bytes, "UTF-8");
    }

    /** 原生塞进 WebView 的分析 JSON 仍可能是银行原数，按已记下的账本月合计改掉。 */
    private static String patchAnalyzePayload(String text) {
        Map<Integer, double[]> months = snapshot();
        if (text == null || months.isEmpty() || !text.contains("TXSDATE")) {
            return text;
        }
        boolean escaped = text.contains("\\\"TXSDATE\\\"");
        String raw = escaped ? text.replace("\\\"", "\"") : text;
        StringBuilder out = new StringBuilder();
        int cursor = 0;
        int from = 0;
        while (true) {
            int at = raw.indexOf("\"TXSDATE\"", from);
            if (at < 0) {
                break;
            }
            int objStart = monthObjectStart(raw, at);
            int objEnd = jsonObjectEnd(raw, objStart);
            if (objStart < 0 || objEnd < 0) {
                from = at + 10;
                continue;
            }
            int ym = yearMonthOf(raw.substring(at, Math.min(raw.length(), at + 40)));
            double[] amt = months.get(ym);
            out.append(raw, cursor, objStart);
            if (amt == null) {
                out.append(raw, objStart, objEnd + 1);
            } else {
                out.append(patchMonthObject(raw.substring(objStart, objEnd + 1), amt));
            }
            cursor = objEnd + 1;
            from = cursor;
        }
        if (cursor == 0) {
            return text;
        }
        out.append(raw.substring(cursor));
        String patched = out.toString();
        if (escaped) {
            patched = patched.replace("\"", "\\\"");
        }
        if (!patched.equals(text)) {
            log("webview payload patched");
        }
        return patched;
    }

    private static int yearMonthOf(String fragment) {
        int quote = fragment.indexOf('"', fragment.indexOf(':') + 1);
        if (quote < 0 || quote + 6 >= fragment.length()) {
            return 0;
        }
        try {
            return Integer.parseInt(fragment.substring(quote + 1, quote + 7));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** TXSDATE 前面最近的左括号往往是 PAY 那一项，要回到包住它的月份对象。 */
    private static int monthObjectStart(String raw, int txAt) {
        int depth = 0;
        boolean inStr = false;
        for (int i = txAt - 1; i >= 0; i--) {
            char c = raw.charAt(i);
            if (inStr) {
                if (c == '"') {
                    int slashes = 0;
                    for (int j = i - 1; j >= 0 && raw.charAt(j) == '\\'; j--) {
                        slashes++;
                    }
                    if (slashes % 2 == 0) {
                        inStr = false;
                    }
                }
                continue;
            }
            if (c == '"') {
                inStr = true;
            } else if (c == '}' || c == ']') {
                depth++;
            } else if (c == '{' || c == '[') {
                if (depth == 0 && c == '{') {
                    return i;
                }
                if (depth > 0) {
                    depth--;
                }
            }
        }
        return -1;
    }

    private static int jsonObjectEnd(String raw, int start) {
        if (start < 0 || start >= raw.length() || raw.charAt(start) != '{') {
            return -1;
        }
        int depth = 0;
        boolean inStr = false;
        for (int i = start; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (inStr) {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    inStr = false;
                }
                continue;
            }
            if (c == '"') {
                inStr = true;
            } else if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static String patchMonthObject(String obj, double[] amt) {
        String patched = patchSide(obj, "INCOME", amt[0]);
        return patchSide(patched, "PAY", amt[1]);
    }

    private static String patchSide(String obj, String key, double amount) {
        int keyAt = obj.indexOf("\"" + key + "\"");
        if (keyAt < 0) {
            return obj;
        }
        int bracket = obj.indexOf('[', keyAt);
        int end = bracket < 0 ? -1 : jsonArrayEnd(obj, bracket);
        if (bracket < 0 || end < 0) {
            return obj;
        }
        String arr = obj.substring(bracket, end + 1);
        String replacement;
        if (amount <= 0.004d) {
            replacement = "[]";
        } else if ("[]".equals(arr.replace(" ", ""))) {
            replacement = "[{\"MOUNT\":\"" + String.format(Locale.US, "%.2f", amount)
                    + "\",\"IPROPORTION\":\"100\",\"TYPE\":\"A\",\"CNT\":\"1\"}]";
        } else {
            replacement = rewriteMounts(arr, amount);
        }
        return obj.substring(0, bracket) + replacement + obj.substring(end + 1);
    }

    private static int jsonArrayEnd(String raw, int start) {
        int depth = 0;
        boolean inStr = false;
        for (int i = start; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (inStr) {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    inStr = false;
                }
                continue;
            }
            if (c == '"') {
                inStr = true;
            } else if (c == '[') {
                depth++;
            } else if (c == ']') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static String rewriteMounts(String arr, double amount) {
        String target = String.format(Locale.US, "%.2f", amount);
        StringBuilder out = new StringBuilder();
        int cursor = 0;
        int found = 0;
        while (true) {
            int at = arr.indexOf("\"MOUNT\"", cursor);
            if (at < 0) {
                break;
            }
            int colon = arr.indexOf(':', at);
            int q1 = arr.indexOf('"', colon + 1);
            int q2 = q1 < 0 ? -1 : arr.indexOf('"', q1 + 1);
            if (colon < 0 || q1 < 0 || q2 < 0) {
                break;
            }
            out.append(arr, cursor, q1 + 1);
            out.append(found == 0 ? target : "0.00");
            found++;
            cursor = q2;
        }
        if (found == 0) {
            return arr;
        }
        out.append(arr.substring(cursor));
        return out.toString();
    }

    private static final String WEB_JS =
            "if(!document.getElementById('yz-css')){var yzCss=document.createElement('style');yzCss.id='yz-css';"
                    + "yzCss.textContent='canvas{visibility:hidden!important}';document.documentElement.appendChild(yzCss);}"
                    + "if(!window.__youzeng){window.__youzeng=1;"
                    + "function yzObjStart(s,at){var d=0,q=0;for(var i=at-1;i>=0;i--){var c=s.charAt(i);"
                    + "if(q){if(c=='\"'&&s.charAt(i-1)!='\\\\')q=0;continue;}if(c=='\"')q=1;"
                    + "else if(c=='}'||c==']')d++;else if(c=='{'||c=='['){if(d==0&&c=='{')return i;if(d>0)d--;}}return -1;}"
                    + "function yzObjEnd(s,st){var d=0,q=0;for(var i=st;i<s.length;i++){var c=s.charAt(i);"
                    + "if(q){if(c=='\\\\'){i++;}else if(c=='\"'){q=0;}continue;}if(c=='\"'){q=1;}"
                    + "else if(c=='{'){d++;}else if(c=='}'){d--;if(d==0)return i;}}return -1;}"
                    + "function yzArrEnd(s,st){var d=0,q=0;for(var i=st;i<s.length;i++){var c=s.charAt(i);"
                    + "if(q){if(c=='\\\\'){i++;}else if(c=='\"'){q=0;}continue;}if(c=='\"'){q=1;}"
                    + "else if(c=='['){d++;}else if(c==']'){d--;if(d==0)return i;}}return -1;}"
                    + "function yzSide(obj,key,amt){var k=obj.indexOf('\"'+key+'\"');if(k<0)return obj;"
                    + "var b=obj.indexOf('[',k);var e=b<0?-1:yzArrEnd(obj,b);if(b<0||e<0)return obj;"
                    + "var arr=obj.substring(b,e+1);var rep;"
                    + "if(amt<=0.004){rep='[]';}"
                    + "else if(arr.replace(/\\s/g,'')=='[]'){rep='[{\"MOUNT\":\"'+amt.toFixed(2)+'\",\"IPROPORTION\":\"100\",\"TYPE\":\"A\",\"CNT\":\"1\"}]';}"
                    + "else{var n=0;rep=arr.replace(/\"MOUNT\"\\s*:\\s*\"[0-9.]+\"/g,function(){n++;return '\"MOUNT\":\"'+(n==1?amt.toFixed(2):'0.00')+'\"';});}"
                    + "return obj.substring(0,b)+rep+obj.substring(e+1);}"
                    + "function yzPatch(s){try{if(!s||s.indexOf('TXSDATE')<0)return s;var map=window.__yzMonths||{};"
                    + "var esc=s.indexOf('\\\\\"TXSDATE\\\\\"')>=0;var raw=esc?s.split('\\\\\"').join('\"'):s;"
                    + "var out='',cur=0,from=0;while(true){var at=raw.indexOf('\"TXSDATE\"',from);if(at<0)break;"
                    + "var st=yzObjStart(raw,at);var en=yzObjEnd(raw,st);if(st<0||en<0){from=at+8;continue;}"
                    + "var frag=raw.substring(at,at+30);var mm=/\"TXSDATE\"\\s*:\\s*\"(\\d{6})/.exec(frag);"
                    + "var pair=mm?map[mm[1]]:[0,0];if(!pair)pair=[0,0];out+=raw.substring(cur,st);"
                    + "var obj=raw.substring(st,en+1);obj=yzSide(obj,'INCOME',pair[0]);obj=yzSide(obj,'PAY',pair[1]);out+=obj;"
                    + "cur=en+1;from=cur;}if(cur==0)return s;out+=raw.substring(cur);"
                    + "return esc?out.split('\"').join('\\\\\"'):out;}catch(e){return s;}}"
                    + "var _parse=JSON.parse;JSON.parse=function(t){if(typeof t=='string')t=yzPatch(t);return _parse.call(this,t);};"
                    + "var d=Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype,'responseText');"
                    + "if(d&&d.get){Object.defineProperty(XMLHttpRequest.prototype,'responseText',{configurable:true,get:function(){"
                    + "var t=d.get.call(this);return (this.readyState==4)?yzPatch(t):t;}});}"
                    + "var _fetch=window.fetch;if(_fetch){window.fetch=function(){return _fetch.apply(this,arguments).then(function(r){"
                    + "return r.clone().text().then(function(t){var n=yzPatch(t);if(n===t)return r;"
                    + "return new Response(n,{status:r.status,statusText:r.statusText,headers:r.headers});});});};}"
                    + "function yzMoney(n){var s=Math.abs(n).toFixed(2);return s.replace(/\\B(?=(\\d{3})+(?!\\d))/g,',');}"
                    + "function yzDocs(){var docs=[document];var fs=document.querySelectorAll('iframe');"
                    + "for(var i=0;i<fs.length;i++){try{if(fs[i].contentDocument)docs.push(fs[i].contentDocument);}catch(e){}}return docs;}"
                    + "function yzRole(el){var p=el;for(var d=0;d<6&&p;d++,p=p.parentElement){var text=p.innerText||'';"
                    + "var monies=text.match(/[\\d,]+\\.\\d{2}/g)||[];if(monies.length!=1)continue;"
                    + "var hasIn=text.indexOf('收入')>=0,hasOut=text.indexOf('支出')>=0,hasBal=text.indexOf('结余')>=0||text.indexOf('超支')>=0;"
                    + "if(hasIn&&!hasOut)return 'in';if(hasOut&&!hasIn)return 'out';if(hasBal&&!hasIn&&!hasOut)return 'bal';}return '';}"
                    + "function yzYear(map,year){var inc=0,pay=0,any=0;for(var k in map){if(String(k).indexOf(year)!==0)continue;any=1;inc+=map[k][0];pay+=map[k][1];}return any?[inc,pay]:[0,0];}"
                    + "function yzPlace(n){var v=Math.floor(Math.abs(n));if(v<10)return '';var names=['','十','百','千','万','十万','百万','千万','亿'];var i=String(v).length-1;return i<names.length?names[i]:'';}"
                    + "function yzHeader(){try{var map=window.__yzMonths||{};var docs=yzDocs();var blob='';"
                    + "for(var a=0;a<docs.length;a++)blob+=docs[a].body?docs[a].body.innerText:'';"
                    + "var seg=(blob.split('收支对比')[0])||blob;var m=seg.match(/(\\d{4})年(\\d{1,2})月/);var pair;"
                    + "if(m){pair=map[m[1]+('0'+m[2]).slice(-2)]||[0,0];}else{var y=seg.match(/(\\d{4})年/);if(!y)return;pair=yzYear(map,y[1]);}"
                    + "var inc=yzMoney(pair[0]),pay=yzMoney(pair[1]),bal=yzMoney(pair[0]-pair[1]);"
                    + "var places={'十':1,'百':1,'千':1,'万':1,'十万':1,'百万':1,'千万':1,'亿':1};"
                    + "for(var a=0;a<docs.length;a++){var body=docs[a].body;if(!body)continue;"
                    + "var walker=docs[a].createTreeWalker(body,NodeFilter.SHOW_TEXT,null);var node;"
                    + "while((node=walker.nextNode())){var raw=node.nodeValue;if(!raw)continue;var trimmed=raw.replace(/\\s/g,'');"
                    + "if(trimmed==='结余'||trimmed==='超支'){var word=pair[0]>=pair[1]?'结余':'超支';if(trimmed!==word)node.nodeValue=raw.replace(trimmed,word);continue;}"
                    + "if(places[trimmed]){var pr=yzRole(node.parentElement);var place=pr=='in'?yzPlace(pair[0]):pr=='out'?yzPlace(pair[1]):null;if(place!==null&&place!==trimmed)node.nodeValue=place;continue;}"
                    + "if(!/\\d+\\.\\d{2}/.test(raw))continue;var role=yzRole(node.parentElement);var next=raw;"
                    + "if(role=='in')next=raw.replace(/[\\d,]+\\.\\d{2}/,inc);"
                    + "else if(role=='out')next=raw.replace(/[\\d,]+\\.\\d{2}/,pay);"
                    + "else if(role=='bal'||raw.indexOf('结余')>=0||raw.indexOf('超支')>=0){"
                    + "if(raw.indexOf('结余')>=0||raw.indexOf('超支')>=0)next=(pair[0]>=pair[1]?'结余 ':'超支 ')+bal;"
                    + "else next=raw.replace(/[\\d,]+\\.\\d{2}/,bal);}"
                    + "if(next!==raw)node.nodeValue=next;}}"
                    + "}catch(e){window.__yzErr=String(e);}}"
                    + "function yzSeg(){return ((document.body&&document.body.innerText)||'').split('收支对比')[0]||'';}"
                    + "function yzKeys(){var seg=yzSeg();var m=seg.match(/(\\d{4})年(\\d{1,2})月/);if(m)return [m[1]+('0'+m[2]).slice(-2)];"
                    + "var y=seg.match(/(\\d{4})年/);if(!y)return [];var keys=[];for(var i=1;i<=12;i++)keys.push(y[1]+('0'+i).slice(-2));return keys;}"
                    + "function yzPoints(){var seg=yzSeg();var map=window.__yzMonths||{};var labels=[],inc=[],pay=[];"
                    + "var m=seg.match(/(\\d{4})年(\\d{1,2})月/);"
                    + "if(m){var y=+m[1],mo=+m[2];for(var i=5;i>=0;i--){var mm=mo-i,yy=y;while(mm<=0){mm+=12;yy--;}var key=''+yy+('0'+mm).slice(-2);var p=map[key]||[0,0];labels.push(mm+'月');inc.push(+p[0]||0);pay.push(+p[1]||0);}}"
                    + "else{var ym=seg.match(/(\\d{4})年/);if(!ym)return null;var year=+ym[1];for(var i=5;i>=0;i--){var yy=year-i,a=0,b=0;for(var k in map){if(String(k).indexOf(''+yy)!==0)continue;a+=map[k][0];b+=map[k][1];}labels.push(yy+'年');inc.push(a);pay.push(b);}}"
                    + "return {labels:labels,inc:inc,pay:pay};}"
                    + "function yzBarHtml(){var s=yzPoints();if(!s)return '';var max=1;for(var i=0;i<s.inc.length;i++)max=Math.max(max,s.inc[i],s.pay[i]);"
                    + "var html='<div style=\"display:flex;align-items:flex-end;height:78%;box-sizing:border-box;\">';"
                    + "for(var i=0;i<s.labels.length;i++){var hi=Math.round(s.inc[i]/max*100),hp=Math.round(s.pay[i]/max*100);"
                    + "html+='<div style=\"flex:1;height:100%;display:flex;align-items:flex-end;justify-content:center;gap:2px;\">'+"
                    + "'<div style=\"width:8px;height:'+hi+'%;background:#e25b45;border-radius:2px 2px 0 0;\"></div>'+"
                    + "'<div style=\"width:8px;height:'+hp+'%;background:#2eaa6a;border-radius:2px 2px 0 0;\"></div></div>';}"
                    + "html+='</div><div style=\"display:flex;height:22%;align-items:center;color:#999;font-size:10px;\">';"
                    + "for(var i=0;i<s.labels.length;i++)html+='<div style=\"flex:1;text-align:center;\">'+s.labels[i]+'</div>';"
                    + "return html+'</div>';}"
                    + "function yzPeriod(){var seg=yzSeg();var m=seg.match(/(\\d{4})年(\\d{1,2})月/);if(m)return {t:'m',y:+m[1],mo:+m[2]};var y=seg.match(/(\\d{4})年/);return {t:'y',y:y?+y[1]:0};}"
                    + "function yzKeysOf(p){if(!p||!p.y)return [];if(p.t=='m')return [''+p.y+('0'+p.mo).slice(-2)];var keys=[];for(var i=1;i<=12;i++)keys.push(''+p.y+('0'+i).slice(-2));return keys;}"
                    + "function yzPrev(p){if(!p||!p.y)return null;if(p.t=='m'){var mo=p.mo-1,y=p.y;if(mo<=0){mo=12;y--;}return {t:'m',y:y,mo:mo};}return {t:'y',y:p.y-1};}"
                    + "function yzAcc(keys,side){var cats=window.__yzCats||{};var acc={};for(var i=0;i<keys.length;i++){var row=cats[keys[i]];if(!row||!row[side])continue;var obj=row[side];for(var k in obj)acc[k]=(acc[k]||0)+Number(obj[k]||0);}return acc;}"
                    + "function yzActiveSide(p){if(window.__yzSide=='in'||window.__yzSide=='out')return window.__yzSide;var acc=yzAcc(yzKeysOf(p),'in');for(var k in acc)if(acc[k]>0.004)return 'in';return 'out';}"
                    + "function yzRankHtml(){var p=yzPeriod();var side=yzActiveSide(p);var cur=yzAcc(yzKeysOf(p),side);var prev=yzAcc(yzKeysOf(yzPrev(p)),side);"
                    + "var arr=[],total=0;for(var k in cur)if(cur[k]>0.004){arr.push([k,cur[k]]);total+=cur[k];}arr.sort(function(a,b){return b[1]-a[1];});"
                    + "var colors=['#e25b45','#e39a3c','#e6c15a','#7eb6e0','#c5d0dc'];var grad=[],legend='',start=0;"
                    + "if(!arr.length)grad.push('#eee 0% 100%');"
                    + "for(var i=0;i<arr.length;i++){var pct=arr[i][1]/total*100,end=start+pct;grad.push(colors[i%colors.length]+' '+start.toFixed(2)+'% '+end.toFixed(2)+'%');start=end;"
                    + "var shown=pct>=99.95?'100%':pct.toFixed(1)+'%';legend+='<div style=\"display:flex;justify-content:space-between;padding:6px 0;font-size:14px;color:#333;\"><span><i style=\"display:inline-block;width:8px;height:8px;border-radius:50%;background:'+colors[i%colors.length]+';margin-right:8px;\"></i>'+arr[i][0]+'</span><span>'+shown+'</span></div>';}"
                    + "var donut='<div style=\"width:128px;height:128px;border-radius:50%;background:conic-gradient('+grad.join(',')+');position:relative;\"><div style=\"position:absolute;left:32px;top:32px;width:64px;height:64px;border-radius:50%;background:#fff;\"></div></div>';"
                    + "var on=side=='in';var btn='display:inline-block;min-width:72px;text-align:center;padding:6px 16px;border-radius:8px;margin:0 8px;font-size:14px;';"
                    + "var tabs='<div style=\"text-align:center;margin:8px 0 12px;\"><span data-side=\"in\" style=\"'+btn+(on?'color:#e25b45;border:1px solid #e25b45;':'color:#666;background:#f7f7f7;border:1px solid #eee;')+'\">收入</span><span data-side=\"out\" style=\"'+btn+(!on?'color:#e25b45;border:1px solid #e25b45;':'color:#666;background:#f7f7f7;border:1px solid #eee;')+'\">支出</span></div>';"
                    + "var rows='';for(var i=0;i<arr.length;i++){var name=arr[i][0],amt=arr[i][1],pct=amt/total*100,diff=amt-(prev[name]||0);"
                    + "var dcolor=diff>0.004?'#e25b45':(diff<-0.004?'#1aa57a':'#999');var dtext=diff>0.004?('↑'+yzMoney(diff)):(diff<-0.004?('↓'+yzMoney(diff)):'');"
                    + "var shown=pct>=99.95?'100%':pct.toFixed(1)+'%';"
                    + "rows+='<div style=\"display:flex;align-items:center;padding:14px 2px;border-top:1px solid #f3f3f3;\">'+"
                    + "'<div style=\"width:36px;height:36px;border-radius:10px;background:#fff1ee;color:#e25b45;text-align:center;line-height:36px;\">'+name.charAt(0)+'</div>'+"
                    + "'<div style=\"flex:1;padding:0 10px;\"><div style=\"font-size:16px;\">'+name+'</div><div style=\"display:flex;align-items:center;margin-top:6px;\"><span style=\"width:52px;color:#999;font-size:12px;\">'+shown+'</span><div style=\"flex:1;height:6px;background:#f2f2f2;border-radius:3px;\"><div style=\"width:'+pct.toFixed(1)+'%;height:100%;background:'+colors[i%colors.length]+';border-radius:3px;\"></div></div></div></div>'+"
                    + "'<div style=\"text-align:right;min-width:92px;\"><div style=\"font-size:18px;font-weight:600;\">'+yzMoney(amt)+'</div>'+(dtext?'<div style=\"margin-top:4px;font-size:12px;color:'+dcolor+';\">'+dtext+'</div>':'')+'</div></div>';}"
                    + "if(!rows)rows='<div style=\"text-align:center;color:#999;padding:28px 0;\">暂无分类</div>';"
                    + "return '<div style=\"background:#fff;padding:8px 8px 4px;\"><div style=\"font-size:18px;font-weight:700;\">分类排行</div>'+tabs+'<div style=\"display:flex;align-items:center;padding:8px 4px 16px;\"><div style=\"width:46%;display:flex;justify-content:center;\">'+donut+'</div><div style=\"width:54%;\">'+legend+'</div></div><div style=\"text-align:right;color:#bbb;font-size:12px;padding-bottom:6px;\">'+(p.t=='y'?'与上年对比':'与上月对比')+'</div>'+rows+'</div>';}"
                    + "function yzOwn(el){while(el){if(el.id=='yz-bars'||el.id=='yz-pie'||el.id=='yz-rank')return true;el=el.parentElement;}return false;}"
                    + "function yzOverlay(canvas,id,html){if(!canvas||!html)return;var host=canvas.parentElement;if(!host)return;"
                    + "if(window.getComputedStyle(host).position=='static')host.style.position='relative';"
                    + "var box=canvas.getBoundingClientRect();var hostBox=host.getBoundingClientRect();var el=document.getElementById(id);"
                    + "if(!el){el=document.createElement('div');el.id=id;host.appendChild(el);}"
                    + "el.style.position='absolute';el.style.left=(box.left-hostBox.left)+'px';el.style.top=(box.top-hostBox.top)+'px';"
                    + "el.style.width=box.width+'px';el.style.height=box.height+'px';el.style.background='#fff';el.style.zIndex='5';el.style.overflow='hidden';"
                    + "if(id=='yz-pie'&&box.width<hostBox.width*0.7)el.style.width=(hostBox.width-(box.left-hostBox.left)-8)+'px';"
                    + "if(el.getAttribute('data-h')!==html){el.setAttribute('data-h',html);el.innerHTML=html;}}"
                    + "function yzBindRank(el){var nodes=el.querySelectorAll('[data-side]');for(var i=0;i<nodes.length;i++){nodes[i].onclick=function(){window.__yzSide=this.getAttribute('data-side');var box=document.getElementById('yz-rank');if(box)box.removeAttribute('data-h');if(window.__yzPaint)window.__yzPaint();};}}"
                    + "function yzFillRank(){var els=document.querySelectorAll('div');var host=null;for(var i=0;i<els.length;i++){if(yzOwn(els[i]))continue;var t=els[i].innerText||'';if(t.indexOf('分类排行')<0||t.indexOf('收入')<0||t.indexOf('支出')<0||t.indexOf('收支对比')>=0)continue;if(!host||t.length<(host.innerText||'').length)host=els[i];}if(!host)return;"
                    + "var html=yzRankHtml();var el=document.getElementById('yz-rank');if(!el){el=document.createElement('div');el.id='yz-rank';host.appendChild(el);}"
                    + "for(var c=0;c<host.children.length;c++){if(host.children[c]!==el)host.children[c].style.display='none';}"
                    + "if(el.getAttribute('data-h')!==html){el.setAttribute('data-h',html);el.innerHTML=html;yzBindRank(el);}}"
                    + "function yzPaint(){try{var body=document.body;if(!body||(body.innerText||'').indexOf('收支分析')<0)return;"
                    + "var list=document.querySelectorAll('canvas');var bar=null;"
                    + "for(var i=0;i<list.length;i++){var c=list[i];c.style.visibility='hidden';var r=c.getBoundingClientRect();if(r.width<20||r.height<20)continue;if(r.width>r.height*1.25)bar=c;}"
                    + "yzOverlay(bar,'yz-bars',yzBarHtml());yzFillRank();"
                    + "}catch(e){window.__yzErr=String(e);}}"
                    + "window.__yzHeader=yzHeader;window.__yzPaint=yzPaint;"
                    + "if(!window.__yzTimer){window.__yzTimer=setInterval(function(){if(window.__yzHeader)window.__yzHeader();if(window.__yzPaint)window.__yzPaint();},700);}}"
                    + "if(!window.__yzObs&&document.body){window.__yzObs=new MutationObserver(function(){if(window.__yzLock)return;window.__yzLock=1;"
                    + "try{if(window.__yzHeader)window.__yzHeader();if(window.__yzPaint)window.__yzPaint();}finally{window.__yzLock=0;}});"
                    + "window.__yzObs.observe(document.body,{subtree:true,childList:true,characterData:true});}"
                    + "if(window.__yzHeader){window.__yzHeader();if(window.__yzPaint)window.__yzPaint();}";

    private static void log(String msg) {
        XposedBridge.log("[youzeng-icbc] [analyze] " + msg);
    }
}
