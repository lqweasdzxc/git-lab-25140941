import os
import json
import logging
import angr
from openai import OpenAI

# 消除 unicorn 警告红字
logging.getLogger('angr.state_plugins.unicorn_engine').setLevel(logging.CRITICAL)

# 1. 初始化 OpenAI 客户端
client = OpenAI(
    api_key=os.environ.get("OPENAI_API_KEY"),
    base_url=os.environ.get("OPENAI_API_BASE")
)

# 2. 全局初始化 angr 项目
BINARY_PATH = "./crackme"
proj = angr.Project(BINARY_PATH, auto_load_libs=False)

# 自动定位死循环(Avoid)地址
try:
    base_addr = proj.loader.main_object.mapped_base
    trap_offset = proj.loader.main_object.get_symbol('gadget_trap').relative_addr
    AVOID_ADDR = base_addr + trap_offset
    print(f"[!] 成功自动定位死循环(Avoid)地址: {hex(AVOID_ADDR)}")
except Exception as e:
    print(f"[-] 获取符号失败，使用备用硬编码地址: {e}")
    AVOID_ADDR = 0x4011c9

# 全局状态，用于在工具间传递
simgr = None

# ==================== 任务一：angr 工具封装（新增信息收集工具） ====================

def tool_check_binary_info() -> str:
    """
    【新增工具】二进制文件基础信息检查工具：获取文件的架构、入口点等基础元数据。
    """
    print("\n[Tool Execution] 正在读取二进制文件基础结构信息...")
    info = (
        f"二进制文件静态分析成功：\n"
        f"- 目标文件: {BINARY_PATH}\n"
        f"- 处理器架构: {proj.arch.name}\n"
        f"- 程序入口点 (Entry Point): {hex(proj.entry)}\n"
        f"- 符号加载基址 (Base Address): {hex(proj.loader.main_object.mapped_base)}\n"
        f"- 侦测到潜在风险函数: gadget_trap (已标记为雷区)\n"
    )
    return info

def tool_explore_until_stdout(find_string: str) -> str:
    """
    语义化探索工具：驱动符号执行向前推进，直到标准输出中出现指定的字符串。
    """
    global simgr
    try:
        state = proj.factory.entry_state()
        simgr = proj.factory.simulation_manager(state)
        
        print(f"\n[Tool Execution] 正在探索路径 -> 尝试在标准输出(stdout)中寻找关键词: '{find_string}'")
        
        simgr.explore(
            find=lambda s: find_string.encode() in s.posix.dumps(1), 
            avoid=AVOID_ADDR
        )
        
        observation = (
            f"探索完毕。当前状态统计：\n"
            f"- 成功命中目标(found)的状态数: {len(simgr.found)}\n"
            f"- 被拦截(avoid)的状态数: {len(simgr.avoid)}\n"
            f"- 正常结束(deadended)的状态数: {len(simgr.deadended)}\n"
            f"- 仍在活跃(active)的状态数: {len(simgr.active)}\n"
        )
        return observation
    except Exception as e:
        return f"工具执行出错: {str(e)}"

def tool_solve_input() -> str:
    """
    输入求解工具：从成功状态中求解出具体的输入字节。
    """
    global simgr
    print("\n[Tool Execution] 正在尝试从成功状态中求解输入...")
    if simgr and len(simgr.found) > 0:
        success_state = simgr.found[0]
        flag_bytes = success_state.posix.dumps(0)
        return f"求解成功！具体输入字节(Flag)为: {flag_bytes}"
    else:
        return "求解失败：当前没有处于 'found' 列表中的成功状态，请先使用探索工具。"

# ==================== 任务二：ReAct 主循环（强化流程约束） ====================

tools_definition = [
    {
        "type": "function",
        "function": {
            "name": "tool_check_binary_info",
            "description": "第一步必须调用。获取目标二进制文件的架构、入口点、基地址等基础元数据，建立初步认知。",
            "parameters": {"type": "object", "properties": {}}
        }
    },
    {
        "type": "function",
        "function": {
            "name": "tool_explore_until_stdout",
            "description": "第二步调用。驱动符号执行向前搜索，需传入期望在程序输出中看到的关键词（例如 'Success'）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "find_string": {"type": "string", "description": "期望在控制台输出中匹配的字符串，例如 'Success'"}
                },
                "required": ["find_string"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "tool_solve_input",
            "description": "第三步调用。当探索工具报告 found 状态大于 0 时，调用此工具解密出最终的密码输入。",
            "parameters": {"type": "object", "properties": {}}
        }
    }
]

def run_react_agent():
    # 在 System Prompt 中强行规定“三阶段标准化逆向流程”
    system_prompt = (
        f"你是一个严格遵循标准作业程序的自动化逆向专家 Agent。\n"
        f"你的目标是分析名为 crackme 的二进制文件，规避死循环地址 {hex(AVOID_ADDR)}，并求解出触发 'Success' 的输入。\n"
        f"为了确保分析报告的完整性，你【必须且只能】按照以下三个阶段逐步推进，每轮交互执行一个阶段，严禁跳过或合并：\n"
        f"1. 【第一轮：环境与资产扫描】：必须首先调用 `tool_check_binary_info` 工具，获取文件基础架构与内存边界。\n"
        f"2. 【第二轮：符号路径探测】：在获得基础信息后，调用 `tool_explore_until_stdout` 工具寻找输出包含 'Success' 的正确路径。\n"
        f"3. 【第三轮：方程求解提取】：当发现 found 状态数 > 0 时，必须调用 `tool_solve_input` 工具求解并输出最终密码。\n"
        f"请严格遵循：Thought（思考）-> Action（调用工具）-> Observation（观察结果）的循环。每一轮请在 Thought 中注明你当前正在执行第几阶段。"
    )
    
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": "请按照标准逆向流程启动对目标程序的分析与求解。"}
    ]
    
    print("[*] 标准3轮流向版 ReAct 自动化逆向分析 Agent 启动...")
    
    for round_num in range(1, 6):
        print(f"\n==================== 第 {round_num} 轮交互 ====================")
        
        response = client.chat.completions.create(
            model="deepseek-v4-pro",  # 改成你实际使用的模型名称
            messages=messages,
            tools=tools_definition,
            tool_choice="auto"
        )
        
        response_message = response.choices[0].message
        messages.append(response_message)
        
        if response_message.content:
            print(f"[Thought]:\n{response_message.content}")
            
        if response_message.tool_calls:
            for tool_call in response_message.tool_calls:
                function_name = tool_call.function.name
                function_args = json.loads(tool_call.function.arguments)
                
                print(f"[Action]: 调用工具 {function_name}，参数: {function_args}")
                
                if function_name == "tool_check_binary_info":
                    obs_result = tool_check_binary_info()
                elif function_name == "tool_explore_until_stdout":
                    obs_result = tool_explore_until_stdout(function_args.get("find_string"))
                elif function_name == "tool_solve_input":
                    obs_result = tool_solve_input()
                    print(f"\n🎉 [Final Observation]:\n{obs_result}")
                    print("[*] 任务成功完成，退出主循环。")
                    return
                else:
                    obs_result = "未知工具"
                
                print(f"[Observation]:\n{obs_result}")
                
                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "name": function_name,
                    "content": obs_result
                })
        else:
            print("[!] 模型本轮没有选择调用工具。")
            
    print("[-] 达到最大轮次，Agent 未能完成求解。")

if __name__ == "__main__":
    run_react_agent()
