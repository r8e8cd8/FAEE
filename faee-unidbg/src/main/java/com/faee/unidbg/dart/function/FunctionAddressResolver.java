package com.faee.unidbg.dart.function;

/** 地址定位：模块内偏移 ⇄ 模拟内存绝对地址；按函数名找到入口（步骤 22 的地址定位入口）。 */
public final class FunctionAddressResolver {
    private final long moduleBase;
    private final FunctionRepository repository;

    public FunctionAddressResolver(long moduleBase, FunctionRepository repository) {
        this.moduleBase = moduleBase;
        this.repository = repository;
    }

    public long moduleBase() {
        return moduleBase;
    }

    public long toAbsolute(long vaddr) {
        return moduleBase + vaddr;
    }

    /** 绝对地址 → 模块内偏移。 */
    public long toModuleOffset(long absolute) {
        return absolute - moduleBase;
    }

    public FunctionDescriptor function(String name) {
        FunctionDescriptor d = repository.get(name);
        if (d == null) {
            throw new IllegalArgumentException("未知函数: " + name + "（已加载: " + repository.all().size() + " 个）");
        }
        return d;
    }

    public long entry(String functionName) {
        return moduleBase + function(functionName).entryVaddr;
    }

    /** addr 落在哪个函数的入口上；不在任何已知入口上返回 null。 */
    public FunctionDescriptor functionAtEntry(long absolute) {
        for (FunctionDescriptor d : repository.all()) {
            if (moduleBase + d.entryVaddr == absolute) {
                return d;
            }
        }
        return null;
    }
}
