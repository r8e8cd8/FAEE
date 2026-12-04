package com.faee.unidbg.dart.execution;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.snapshot.SnapshotManifest;
import com.faee.unidbg.snapshot.SnapshotMemoryMapper;

/** 一次调用前准备好的执行现场：快照环境 + 模块基址 + 停靠页。 */
public final class DartExecutionContext {
    public final FaeeEmulator faee;
    public final SnapshotManifest manifest;
    public final SnapshotMemoryMapper mapper;
    public final long moduleBase;   // libapp.so 真机基址
    public final long park;         // LR 停靠页（ret 落点）
    public final long dartSp;       // Dart SP（参数槽）
    /** 记录的补丁（受控修改，透明可审计）：地址 -> 旧值(8B) */
    public final java.util.List<String> patches = new java.util.ArrayList<>();

    public DartExecutionContext(FaeeEmulator faee, SnapshotManifest manifest,
                                SnapshotMemoryMapper mapper, long moduleBase,
                                long park, long dartSp) {
        this.faee = faee;
        this.manifest = manifest;
        this.mapper = mapper;
        this.moduleBase = moduleBase;
        this.park = park;
        this.dartSp = dartSp;
    }
}
