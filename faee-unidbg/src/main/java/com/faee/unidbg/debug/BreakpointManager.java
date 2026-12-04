package com.faee.unidbg.debug;

import com.faee.unidbg.dart.function.FunctionAddressResolver;
import com.faee.unidbg.json.Json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 断点管理（步骤 15）：绝对地址 / 模块偏移 / 函数入口三种添加方式，增删、启停、命中统计、条件、配置保存与恢复。 */
public final class BreakpointManager {
    private final Map<Long, Breakpoint> byAddr = new LinkedHashMap<>();

    /** 添加绝对地址断点；该地址已有断点则返回已有断点并更新标签。 */
    public synchronized Breakpoint add(long addr, String label) {
        if ((addr & 3) != 0) {
            throw new IllegalArgumentException("断点地址必须 4 字节对齐: 0x" + Long.toHexString(addr));
        }
        Breakpoint bp = byAddr.get(addr);
        if (bp == null) {
            bp = new Breakpoint(addr, label);
            byAddr.put(addr, bp);
        } else if (label != null && !label.isEmpty()) {
            bp.label = label;
        }
        return bp;
    }

    /** 模块偏移断点。 */
    public Breakpoint addModuleOffset(FunctionAddressResolver resolver, long vaddr, String label) {
        return add(resolver.toAbsolute(vaddr), label);
    }

    /** 函数入口断点。 */
    public Breakpoint addFunctionEntry(FunctionAddressResolver resolver, String functionName) {
        return add(resolver.entry(functionName), functionName);
    }

    public synchronized boolean remove(long addr) {
        return byAddr.remove(addr) != null;
    }

    public synchronized Breakpoint get(long addr) {
        return byAddr.get(addr);
    }

    public synchronized Breakpoint setEnabled(long addr, boolean enabled) {
        Breakpoint bp = byAddr.get(addr);
        if (bp == null) {
            throw new IllegalArgumentException("没有位于 0x" + Long.toHexString(addr) + " 的断点");
        }
        bp.enabled = enabled;
        return bp;
    }

    /** 执行引擎每条指令查询：该地址是否有启用的断点。 */
    synchronized Breakpoint enabledAt(long addr) {
        Breakpoint bp = byAddr.get(addr);
        return bp != null && bp.enabled ? bp : null;
    }

    public synchronized List<Breakpoint> all() {
        return new ArrayList<>(byAddr.values());
    }

    public synchronized int size() {
        return byAddr.size();
    }

    public synchronized void clear() {
        byAddr.clear();
    }

    /** 导出为可保存的 JSON 字符串。 */
    public synchronized String exportJson() {
        List<Object> l = new ArrayList<>();
        for (Breakpoint bp : byAddr.values()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("addr", String.format("0x%x", bp.addr));
            m.put("label", bp.label);
            m.put("enabled", bp.enabled);
            m.put("hits", bp.hitCount);
            l.add(m);
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("schema", "faee.breakpoints/v1");
        root.put("breakpoints", l);
        return Json.write(root);
    }

    /** 从 exportJson 的输出恢复（条件断点的谓词无法序列化，需要调用方重新设置）。 */
    public synchronized int importJson(String json) {
        Map<String, Object> root = Json.parseObject(json);
        List<Object> l = Json.arr(root, "breakpoints");
        int n = 0;
        if (l == null) {
            return 0;
        }
        for (Object o : l) {
            if (!(o instanceof Map)) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) o;
            Long addr = Json.num(m, "addr");
            if (addr == null) {
                continue;
            }
            Breakpoint bp = add(addr, Json.str(m, "label"));
            Object en = m.get("enabled");
            bp.enabled = !(en instanceof Boolean) || (Boolean) en;
            Long hits = Json.num(m, "hits");
            bp.hitCount = hits == null ? 0 : hits.intValue();
            n++;
        }
        return n;
    }
}
