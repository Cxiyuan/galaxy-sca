# 全局抑制 notice 日志：所有 notice 类型都不再写 notice.log。
#
# Zeek 9.0.2 源码依据（tag v9.0.2）：
# 1) scripts/base/frameworks/notice/main.zeek 的 export 块导出 Notice::LOG；
#    该流在 event zeek_init() &priority=5 中通过 Log::create_stream 创建
#    （$path="notice"），同一 zeek_init 中也创建 Notice::ALARM_LOG。
# 2) 所有 notice 的落盘都集中在该文件的
#    hook Notice::notice(n: Notice::Info) &priority=-5：
#        if ( ACTION_LOG in n$actions )
#            Log::write(Notice::LOG, n);
#    同文件 hook Notice::policy(n) &priority=10 默认给每个 notice 添加
#    ACTION_LOG。因此 Weird、CaptureLoss、签名、packet-filter 等全部 notice
#    类型都会经过该写入点，无需逐类型枚举，也不需要移除 notice 框架。
# 3) scripts/base/frameworks/logging/main.zeek 导出 Log::disable_stream；
#    src/logging/Manager.cc 中 Manager::DisableStream 把 stream->enabled
#    置为 false，Manager::Write 在 enabled 为 false 时立即返回。writer 是在
#    Manager::WriteToFilters -> CreateWriterForFilter 中首次写入时才惰性创建
#    的；创建流本身只注册 filter，不会打开文件。因此正常启动流程下连空的
#    notice.log 都不会生成。
# 4) 事件体按 &priority 从高到低稳定排序，见 src/Func.cc：
#    std::ranges::stable_sort(bodies, std::ranges::greater(), &Body::priority)。
#    所以 &priority=4 在 notice 流创建的 &priority=5 之后、默认优先级 0 的
#    zeek_init 处理函数之前执行，能在开始收包前完成禁用。
#
# 时序注意：优先级不能高于 5，否则执行时流尚未创建，Manager::DisableStream
# 会返回 false，随后 create_stream 仍会把新流置为 enabled；也不宜使用 -10
# 这类低于默认优先级 0 的值，否则启动阶段一旦产生 notice 仍可能落盘。例如
# scripts/base/frameworks/packet-filter/main.zeek 在 event zeek_init()
# &priority=-6 中调用 install()，过滤器编译/安装失败时会产生 notice；priority=4
# 会赶在该处理函数之前完成禁用，而 -10 则在其之后。
#
# 本脚本只禁用 Notice::LOG 这一日志流；notice 事件、抑制逻辑及其他 action
# （例如 alarm）仍由 base 脚本正常使用。

event zeek_init() &priority=4
	{
	Log::disable_stream(Notice::LOG);
	}
