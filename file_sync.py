#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
同步核心逻辑模块
用于文件夹管理工具（Myfile）
"""

import os
import logging
import time
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple, Any
from fm_utils import (
    get_file_info, get_file_hash, copy_file,
    should_ignore_file, format_timestamp, parse_ignore_patterns,
    compare_files
)


class SyncEngine:
    """
    文件同步引擎类
    实现单向和双向同步功能
    """
    
    def __init__(self) -> None:
        self._stop_requested = False
        self._pause_requested = False
        self._current_progress = 0
        self._total_files = 0
        self._processed_files = 0
        self._sync_log: List[str] = []
        self._current_file = ""
        self._scan_errors: List[Dict[str, str]] = []   # 上次扫描失败项(含原因)
        self._failures: List[Dict[str, str]] = []      # 上次执行的失败操作(复制/更新/删除)
        self._log_file_handle: Optional[Any] = None
        self._log_file_path = ""  # 不额外写 log.txt，日志统一由主程序日志系统处理
        self._progress_callback: Optional[callable] = None
        self._log_callback: Optional[callable] = None
        self._delete_callback: Optional[callable] = None
        self._shutdown = False
    
    def set_progress_callback(self, callback: callable) -> None:
        """设置进度回调函数"""
        self._progress_callback = callback
    
    def _notify_progress(self) -> None:
        """通知进度更新"""
        if self._shutdown:
            return
            
        self._current_progress = self.get_progress()
        if self._progress_callback:
            try:
                self._progress_callback(self._current_progress, self._current_file)
            except Exception as e:
                pass
        # 日志已在 _log_message 中实时回调，这里不再重复发送
    
    def set_log_callback(self, callback: callable) -> None:
        """设置日志回调函数"""
        self._log_callback = callback

    def set_delete_callback(self, callback: callable) -> None:
        """设置删除回调，签名为 callback(path, is_dir) -> bool。"""
        self._delete_callback = callback

    def _delete_path(self, path: str, is_dir: bool) -> bool:
        """删除文件或空目录;外部回调可覆盖删除方式。

        没有回调时走引擎的统一删除入口 cleaner.delete_path —— 默认把目标
        移入回收站(可恢复),永久删除只能在设置里显式开启,保护名单在入口内
        强制校验。这里不做 os.remove 兜底,避免绕过删除策略。
        """
        if self._delete_callback is not None:
            try:
                return bool(self._delete_callback(path, is_dir))
            except Exception as exc:
                self._log_message(f"删除失败: {path}: {exc}", "error")
                return False
        try:
            from cleaner import delete_path
            result = delete_path(path)
            if not result.get("ok"):
                self._log_message(
                    f"删除未成功: {path}: {result.get('reason') or '未知原因'}",
                    "warning",
                )
            return bool(result.get("ok"))
        except Exception as exc:
            self._log_message(f"删除失败: {path}: {exc}", "error")
            return False
    
    def stop(self) -> None:
        """停止同步任务"""
        self._shutdown = True
        self._stop_requested = True
        self._log_message("同步任务已停止")
        if self._log_file_handle is not None:
            try:
                self._log_file_handle.close()
                self._log_file_handle = None
            except Exception:
                pass
    
    def pause(self) -> None:
        """暂停同步任务"""
        self._pause_requested = True
        self._log_message("同步任务已暂停")
    
    def resume(self) -> None:
        """恢复同步任务"""
        self._pause_requested = False
        self._log_message("同步任务已恢复")
    
    def is_stopped(self) -> bool:
        """检查是否已停止"""
        return self._stop_requested
    
    def is_paused(self) -> bool:
        """检查是否已暂停"""
        return self._pause_requested
    
    def get_progress(self) -> int:
        """获取同步进度"""
        if self._total_files == 0:
            return 0
        return min(100, int((self._processed_files / self._total_files) * 100))
    
    def get_log(self) -> List[str]:
        """获取同步日志"""
        return self._sync_log
    
    def clear_log(self) -> None:
        """清空同步日志"""
        self._sync_log = []
    
    def _log_message(self, message: Any, log_type: str = "info") -> None:
        """
        记录日志信息
        
        Args:
            message: 日志消息
            log_type: 日志类型 (info, warning, error)
        """
        if self._shutdown:
            return
            
        try:
            safe_message = str(message).encode('utf-8', errors='ignore').decode('utf-8')
            timestamp = format_timestamp()
            log_entry = f"[{timestamp}] {safe_message}"
            self._sync_log.append(log_entry)
            
            if log_type == "info":
                logging.info(safe_message)
            elif log_type == "warning":
                logging.warning(safe_message)
            elif log_type == "error":
                logging.error(safe_message)
            
            if self._log_file_path:
                try:
                    if self._log_file_handle is None:
                        self._log_file_handle = open(self._log_file_path, 'a', encoding='utf-8', errors='ignore')
                    self._log_file_handle.write(f"{log_entry}\n")
                    self._log_file_handle.flush()
                except Exception:
                    pass

            # 实时通知日志回调（回调内部自行切回 UI 主线程）
            if self._log_callback:
                try:
                    self._log_callback(log_entry)
                except Exception:
                    pass
        except Exception as e:
            pass
    
    def _check_pause_stop(self) -> bool:
        """检查是否需要暂停或停止"""
        if self._stop_requested:
            return False
        
        while self._pause_requested and not self._stop_requested:
            time.sleep(0.5)
        
        return not self._stop_requested
    
    def _record_failure(self, rel_path: str, op: str, reason: str) -> None:
        """记录一次失败的同步操作:写 error 日志 + 计入失败清单。

        复制/更新失败不能静默 —— 否则界面上会显示「同步完成」而文件其实没过去。
        """
        self._failures.append({"path": rel_path, "op": op, "reason": reason})
        self._log_message(f"{op}失败: {rel_path}({reason})", "error")

    def _finish_report(self, operations: int, done_text: str) -> bool:
        """收尾:有失败项就如实汇报并返回 False,让界面显示「失败」而不是「完成」。"""
        self._current_file = ""
        self._processed_files = self._total_files
        self._notify_progress()
        if self._failures:
            shown = "、".join(item["path"] for item in self._failures[:5])
            more = f" 等 {len(self._failures)} 项" if len(self._failures) > 5 else ""
            self._log_message(
                f"{done_text}但有 {len(self._failures)} 项失败(成功 {operations} 项):"
                f"{shown}{more}",
                "error",
            )
            return False
        self._log_message(f"{done_text}执行操作数: {operations}")
        return True

    def _scan_files(self, root_dir: str, ignore_patterns: Optional[List[str]] = None,
                    compute_hash: bool = False) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, str]]]:
        """扫描目录中的所有文件。

        返回 (files_info, errors):
          errors 非空表示「有文件/目录没读到」,此时调用方**不得**执行
          同步删除 —— 否则会把「读不到」误判成「源端没有」,删掉目标端的好文件。

        Args:
            root_dir: 根目录路径
            ignore_patterns: 忽略模式列表
            compute_hash: 是否计算文件哈希值
        """
        files_info = {}
        errors: List[Dict[str, str]] = []

        if not os.path.exists(root_dir):
            return files_info, errors

        def _on_walk_error(exc):
            errors.append({
                "path": getattr(exc, "filename", None) or root_dir,
                "reason": str(exc),
            })

        for dirpath, dirnames, filenames in os.walk(root_dir, onerror=_on_walk_error):
            # 过滤掉应该忽略的文件
            for filename in filenames:
                file_path = os.path.join(dirpath, filename)
                if not should_ignore_file(file_path, ignore_patterns):
                    # 计算相对路径作为键
                    rel_path = os.path.relpath(file_path, root_dir)
                    file_info = get_file_info(file_path, compute_hash=compute_hash)
                    if file_info:  # 取不到信息(被占用/无权限)时记录错误,交由调用方决定
                        files_info[rel_path] = file_info
                    else:
                        errors.append({"path": file_path, "reason": "无法获取文件信息"})
            
            # 过滤掉应该忽略的目录
            dirnames[:] = [d for d in dirnames 
                          if not should_ignore_file(os.path.join(dirpath, d), ignore_patterns)]
            
            # 检查是否需要停止
            if self._stop_requested:
                return {}, errors
        
        return files_info, errors
    
    def _scan_directories(self, root_dir: str, ignore_patterns: Optional[List[str]] = None) -> Set[str]:
        """
        扫描目录中的所有目录（包括空目录）
        
        Args:
            root_dir: 根目录路径
            ignore_patterns: 忽略模式列表
        
        Returns:
            set: 目录相对路径的集合
        """
        dirs_set: Set[str] = set()
        
        if not os.path.exists(root_dir):
            return dirs_set
        
        # 添加根目录本身
        dirs_set.add('.')
        
        for dirpath, dirnames, filenames in os.walk(root_dir):
            # 过滤掉应该忽略的目录
            dirnames[:] = [d for d in dirnames 
                          if not should_ignore_file(os.path.join(dirpath, d), ignore_patterns)]
            
            # 添加当前目录下的所有子目录
            for dirname in dirnames:
                dir_path = os.path.join(dirpath, dirname)
                rel_path = os.path.relpath(dir_path, root_dir)
                dirs_set.add(rel_path)
            
            # 检查是否需要停止
            if self._stop_requested:
                return set()
        
        return dirs_set
    
    def sync_one_way(self, source_dir: str, dest_dir: str, sync_delete: bool = False, ignore_patterns: Optional[List[str]] = None) -> bool:
        """
        单向同步
        
        Args:
            source_dir: 源目录
            dest_dir: 目标目录
            sync_delete: 是否同步删除
            ignore_patterns: 忽略模式列表
        
        Returns:
            bool: 同步是否成功
        """
        try:
            self._stop_requested = False
            self._pause_requested = False
            self._current_progress = 0
            self._processed_files = 0
            self._sync_log = []
            self._scan_errors = []
            self._failures = []

            # 源目录必须存在且是目录:否则「源端 0 个文件」会被当成
            # 「目标端全部多余」,sync_delete 会把目标目录清空(数据丢失)。
            if not os.path.isdir(source_dir):
                self._log_message(f"源目录不存在或不可访问,已中止同步: {source_dir}", "error")
                return False

            self._log_message(f"开始同步: {source_dir} -> {dest_dir}")
            
            # 解析忽略模式
            if isinstance(ignore_patterns, str):
                ignore_patterns = parse_ignore_patterns(ignore_patterns)
            
            # 扫描源目录和目标目录
            self._log_message("正在扫描源目录...")
            if not self._check_pause_stop():
                return False
            
            source_files, source_errors = self._scan_files(source_dir, ignore_patterns)
            if self._stop_requested:
                return False
            
            self._log_message("正在扫描目标目录...")
            if not self._check_pause_stop():
                return False
            
            dest_files, dest_errors = self._scan_files(dest_dir, ignore_patterns)
            if self._stop_requested:
                return False
            self._scan_errors = list(source_errors) + list(dest_errors)
            
            # 计算总文件数（包括源文件处理和删除操作）
            delete_count = sum(1 for rel_path in dest_files if rel_path not in source_files)
            self._total_files = len(source_files) + delete_count
            
            # 执行同步
            operations = 0
            
            # 1. 复制或更新文件
            for rel_path, source_info in source_files.items():
                if not self._check_pause_stop():
                    return False
                
                dest_path = os.path.join(dest_dir, rel_path)
                
                if rel_path not in dest_files:
                    # 文件不存在，需要复制
                    self._log_message(f"复制文件: {rel_path}")
                    self._current_file = rel_path
                    if copy_file(source_info['path'], dest_path):
                        operations += 1
                    else:
                        self._record_failure(rel_path, "复制", "写入目标失败(被占用或无权限)")
                else:
                    # 文件存在，检查是否需要更新
                    dest_info = dest_files[rel_path]
                    if source_info['mtime'] > dest_info['mtime'] or source_info['size'] != dest_info['size']:
                        self._log_message(f"更新文件: {rel_path}")
                        self._current_file = rel_path
                        if copy_file(source_info['path'], dest_path, overwrite=True):
                            operations += 1
                        else:
                            self._record_failure(rel_path, "更新", "覆盖失败(旧文件已保留)")
                
                self._processed_files += 1
                self._notify_progress()
            
            # 2. 同步删除（如果启用）- 删除多余的文件和文件夹
            if sync_delete and self._scan_errors:
                # 扫描不完整时「源端没有」可能只是「没读到」,绝不能据此删除目标
                self._log_message(
                    f"扫描有 {len(self._scan_errors)} 处失败(被占用/无权限),"
                    f"为安全起见本次跳过同步删除",
                    "warning",
                )
                for err in self._scan_errors[:5]:
                    self._log_message(f"  未读到: {err['path']}: {err['reason']}", "warning")
            elif sync_delete:
                # 扫描源目录和目标目录的目录结构
                source_dirs = self._scan_directories(source_dir, ignore_patterns)
                dest_dirs = self._scan_directories(dest_dir, ignore_patterns)
                
                # 删除多余的文件
                for rel_path, dest_info in dest_files.items():
                    if not self._check_pause_stop():
                        return False
                    
                    if rel_path not in source_files:
                        dest_path = dest_info['path']
                        if os.path.isfile(dest_path):
                            self._log_message(f"删除文件: {rel_path}")
                            self._current_file = rel_path
                            if self._delete_path(dest_path, False):
                                operations += 1
                    
                    self._processed_files += 1
                    self._notify_progress()
                
                # 删除多余的文件夹（从深到浅删除，避免删除父目录时子目录已不存在）
                dirs_to_delete = []
                for rel_dir in dest_dirs:
                    if rel_dir not in source_dirs:
                        # 跳过根目录
                        if rel_dir == '.':
                            continue
                        dest_dir_path = os.path.join(dest_dir, rel_dir)
                        if os.path.exists(dest_dir_path) and os.path.isdir(dest_dir_path):
                            dirs_to_delete.append((rel_dir, dest_dir_path))
                
                # 按路径深度排序，从深到浅删除
                dirs_to_delete.sort(key=lambda x: x[0].count(os.sep), reverse=True)
                for rel_dir, dest_dir_path in dirs_to_delete:
                    if not self._check_pause_stop():
                        return False
                    if os.path.exists(dest_dir_path):
                        # 忽略文件、未扫描到的新文件或删除失败的子项都会让目录非空。
                        # 此时保留目录，绝不能递归清空。
                        try:
                            if os.listdir(dest_dir_path):
                                self._log_message(f"保留非空文件夹: {rel_dir}")
                                continue
                        except OSError as exc:
                            self._log_message(f"无法检查文件夹，已保留: {rel_dir}: {exc}", "warning")
                            continue
                        self._log_message(f"删除文件夹: {rel_dir}")
                        self._current_file = rel_dir
                        if self._delete_path(dest_dir_path, True):
                            operations += 1
            
            return self._finish_report(operations, "同步完成。")
            
        except Exception as e:
            self._log_message(f"同步过程中发生错误: {str(e)}", "error")
            return False
    
    def sync_two_way(self, dir_a: str, dir_b: str, sync_delete: bool = False, ignore_patterns: Optional[List[str]] = None) -> bool:
        """
        双向同步（优化版本）
        
        Args:
            dir_a: 目录A
            dir_b: 目录B
            sync_delete: 是否同步删除
            ignore_patterns: 忽略模式列表
        
        Returns:
            bool: 同步是否成功
        """
        try:
            self._stop_requested = False
            self._pause_requested = False
            self._current_progress = 0
            self._processed_files = 0
            self._sync_log = []
            self._scan_errors = []
            self._failures = []

            for side, path in (("A", dir_a), ("B", dir_b)):
                if not os.path.isdir(path):
                    self._log_message(
                        f"目录{side}不存在或不可访问,已中止双向同步: {path}",
                        "error",
                    )
                    return False

            self._log_message(f"开始双向同步: {dir_a} ↔ {dir_b}")
            
            # 解析忽略模式
            if isinstance(ignore_patterns, str):
                ignore_patterns = parse_ignore_patterns(ignore_patterns)
            
            # 扫描两个目录
            self._log_message("正在扫描目录A...")
            if not self._check_pause_stop():
                return False
            
            files_a, errors_a = self._scan_files(dir_a, ignore_patterns)
            if self._stop_requested:
                return False
            
            self._log_message("正在扫描目录B...")
            if not self._check_pause_stop():
                return False
            
            files_b, errors_b = self._scan_files(dir_b, ignore_patterns)
            if self._stop_requested:
                return False
            self._scan_errors = list(errors_a) + list(errors_b)
            
            # 计算总文件数
            self._total_files = len(files_a) + len(files_b)
            
            # 执行双向同步
            operations = 0
            conflicts = []
            
            # 1. A → B 的同步
            for rel_path, info_a in files_a.items():
                if not self._check_pause_stop():
                    return False
                
                if rel_path not in files_b:
                    # A有B没有，复制到B
                    dest_path = os.path.join(dir_b, rel_path)
                    self._log_message(f"复制: {rel_path}")
                    self._current_file = f"A→B: {rel_path}"
                    if copy_file(info_a['path'], dest_path):
                        operations += 1
                    else:
                        self._record_failure(f"A→B: {rel_path}", "复制", "写入目标失败(被占用或无权限)")
                else:
                    # 两边都有，检查是否需要更新
                    info_b = files_b[rel_path]
                    if info_a['mtime'] > info_b['mtime']:
                        # A较新，复制到B
                        dest_path = os.path.join(dir_b, rel_path)
                        self._log_message(f"更新: {rel_path}")
                        self._current_file = f"A→B: {rel_path}"
                        if copy_file(info_a['path'], dest_path, overwrite=True):
                            operations += 1
                        else:
                            self._record_failure(f"A→B: {rel_path}", "更新", "覆盖失败(旧文件已保留)")
                    elif info_b['mtime'] > info_a['mtime']:
                        # B较新，需要在B→A同步时处理
                        pass
                    elif info_a['size'] != info_b['size']:
                        # 时间相同但大小不同，记录冲突
                        conflicts.append(rel_path)
                        self._log_message(f"警告：文件冲突（时间相同但大小不同）: {rel_path}", "warning")
                
                self._processed_files += 1
                self._notify_progress()
            
            # 2. B → A 的同步
            for rel_path, info_b in files_b.items():
                if not self._check_pause_stop():
                    return False
                
                if rel_path not in files_a:
                    # B有A没有，复制到A
                    dest_path = os.path.join(dir_a, rel_path)
                    self._log_message(f"复制: {rel_path}")
                    self._current_file = f"B→A: {rel_path}"
                    if copy_file(info_b['path'], dest_path):
                        operations += 1
                    else:
                        self._record_failure(f"B→A: {rel_path}", "复制", "写入目标失败(被占用或无权限)")
                else:
                    # 两边都有，检查是否需要更新
                    info_a = files_a[rel_path]
                    if info_b['mtime'] > info_a['mtime']:
                        # B较新，复制到A
                        dest_path = os.path.join(dir_a, rel_path)
                        self._log_message(f"更新: {rel_path}")
                        self._current_file = f"B→A: {rel_path}"
                        if copy_file(info_b['path'], dest_path, overwrite=True):
                            operations += 1
                        else:
                            self._record_failure(f"B→A: {rel_path}", "更新", "覆盖失败(旧文件已保留)")
                
                self._processed_files += 1
                self._notify_progress()
            
            # 3. 同步删除（如果启用）- 优化后的安全策略
            if sync_delete and self._scan_errors:
                # 扫描不完整时不做任何「多余文件」判定(标准 §2.3)
                self._log_message(
                    f"扫描有 {len(self._scan_errors)} 处失败(被占用/无权限),"
                    f"为安全起见本次跳过差异判定与同步删除",
                    "warning",
                )
            elif sync_delete:
                # 找出只在一个目录中存在的文件
                only_in_a = set(rel_path for rel_path in files_a if rel_path not in files_b)
                only_in_b = set(rel_path for rel_path in files_b if rel_path not in files_a)
                
                if only_in_a or only_in_b:
                    self._log_message(f"发现同步差异: A中有{len(only_in_a)}个唯一文件，B中有{len(only_in_b)}个唯一文件")
                    
                    # 为安全起见，记录差异但不自动删除，让用户决定
                    if only_in_a:
                        self._log_message(f"注意：目录A中有{len(only_in_a)}个文件在B中不存在", "warning")
                        for rel_path in list(only_in_a)[:5]:  # 只显示前5个
                            self._log_message(f"  A独有: {rel_path}", "warning")
                        if len(only_in_a) > 5:
                            self._log_message(f"  ... 还有{len(only_in_a) - 5}个文件", "warning")
                    
                    if only_in_b:
                        self._log_message(f"注意：目录B中有{len(only_in_b)}个文件在A中不存在", "warning")
                        for rel_path in list(only_in_b)[:5]:  # 只显示前5个
                            self._log_message(f"  B独有: {rel_path}", "warning")
                        if len(only_in_b) > 5:
                            self._log_message(f"  ... 还有{len(only_in_b) - 5}个文件", "warning")
            
            # 4. 报告冲突
            if conflicts:
                self._log_message(f"发现 {len(conflicts)} 个文件冲突", "warning")
                for conflict in conflicts[:10]:
                    self._log_message(f"冲突文件: {conflict}", "warning")
                if len(conflicts) > 10:
                    self._log_message(f"... 还有{len(conflicts) - 10}个冲突文件", "warning")
            
            return self._finish_report(operations, "双向同步完成。")
            
        except Exception as e:
            self._log_message(f"双向同步过程中发生错误: {str(e)}", "error")
            return False
    
    def _scan_by_size(self, root_dir: str, ignore_patterns: Optional[List[str]] = None) -> Dict[int, List[str]]:
        """
        按文件大小快速扫描目录，返回 {size: [paths]}。
        不计算哈希，仅做 os.stat，用于 find_same_files 的第一遍筛选。
        """
        result: Dict[int, List[str]] = {}
        if not os.path.exists(root_dir):
            return result
        for dirpath, dirnames, filenames in os.walk(root_dir):
            for filename in filenames:
                file_path = os.path.join(dirpath, filename)
                if should_ignore_file(file_path, ignore_patterns):
                    continue
                try:
                    file_size = os.path.getsize(file_path)
                except OSError:
                    continue
                result.setdefault(file_size, []).append(file_path)
            # 过滤目录
            dirnames[:] = [d for d in dirnames
                          if not should_ignore_file(os.path.join(dirpath, d), ignore_patterns)]
            if self._stop_requested:
                return {}
        return result

    def _hash_candidates(self, size_map: Dict[int, List[str]], sizes: Set[int], label: str = "") -> Dict[int, Dict[str, str]]:
        """
        对指定大小集合中的文件计算 MD5 哈希，返回 {size: {path: hash}}。
        跳过 0 字节和未在 sizes 中的文件。
        """
        result: Dict[int, Dict[str, str]] = {}
        if not sizes:
            return result
        # 收集所有需要哈希的文件
        todo: List[str] = []
        for size in sizes:
            todo.extend(size_map.get(size, []))
        total = len(todo)
        if total == 0:
            return result
        # 不再修改 self._total_files，由调用方 find_same_files 一次性设置正确合计
        done = 0
        last_reported = 0
        for path in todo:
            if self._stop_requested:
                return result
            while self._pause_requested and not self._stop_requested:
                time.sleep(0.5)
            try:
                file_hash = get_file_hash(path)
            except Exception as e:
                self._log_message(f"计算哈希失败 {path}: {str(e)}", "warning")
                file_hash = None
            if file_hash is None:
                done += 1
                self._processed_files += 1
                self._notify_progress()
                continue
            try:
                size = os.path.getsize(path)
            except OSError:
                done += 1
                self._processed_files += 1
                self._notify_progress()
                continue
            result.setdefault(size, {})[path] = file_hash
            done += 1
            self._processed_files += 1
            self._current_file = path
            self._notify_progress()
            # 节流日志：每处理 10% 报告一次
            if done - last_reported >= max(1, total // 10) or done == total:
                last_reported = done
                pct = (done / total) * 100
                tag = f"[{label}] " if label else ""
                self._log_message(f"{tag}哈希进度: {pct:.0f}% ({done}/{total})")
        return result

    def compare_directories(self, dir_a: str, dir_b: str, ignore_patterns: Optional[List[str]] = None,
                            compute_hash: bool = False) -> List[Tuple[str, str, str, str]]:
        """按相对路径比较两个目录，返回路径、状态及两侧完整路径。

        compare_hash=True 时，对大小与修改时间都一致的文件再比 MD5，
        避免「同大小但内容不同」被判成相同。文件较多时明显变慢。
        """
        if isinstance(ignore_patterns, str):
            ignore_patterns = parse_ignore_patterns(ignore_patterns)
        self._stop_requested = False
        self._pause_requested = False
        files_a, _errors_a = self._scan_files(dir_a, ignore_patterns, compute_hash=compute_hash)
        if self._stop_requested:
            return []
        files_b, _errors_b = self._scan_files(dir_b, ignore_patterns, compute_hash=compute_hash)
        if self._stop_requested:
            return []

        result = []
        for rel_path in sorted(set(files_a) | set(files_b), key=str.lower):
            info_a = files_a.get(rel_path)
            info_b = files_b.get(rel_path)
            if info_a is None:
                status = "only_b"
            elif info_b is None:
                status = "only_a"
            elif info_a["size"] != info_b["size"]:
                status = "different"
            elif compute_hash:
                # 哈希模式只看内容，不看修改时间：
                # 同一份文件被改过时间戳但内容未变，应判为相同。
                status = "same" if info_a.get("hash") == info_b.get("hash") else "different"
            elif info_a["mtime"] != info_b["mtime"]:
                status = "different"
            else:
                status = "same"
            result.append((
                rel_path,
                status,
                info_a["path"] if info_a else "",
                info_b["path"] if info_b else "",
            ))
        return result

    def find_same_files(self, dir_a: str, dir_b: str, ignore_patterns: Optional[List[str]] = None, show_duplicates: bool = False) -> List[Tuple[str, str]]:
        """
        查找两个目录中的相同文件
        
        Args:
            dir_a: 目录A路径
            dir_b: 目录B路径
            ignore_patterns: 忽略模式列表
            show_duplicates: 是否显示重复项
        
        Returns:
            list: 相同文件列表，每个元素是包含两个文件路径的元组
        """
        try:
            self._stop_requested = False
            self._pause_requested = False
            self._current_progress = 0
            self._processed_files = 0
            self._total_files = 0  # 重置以避免上一次任务的脏值
            self._sync_log = []
            
            self._log_message(f"========== 开始查找相同文件 ==========")
            self._log_message(f"比对目录: {dir_a} <-> {dir_b}")
            self._log_message(f"忽略模式: {ignore_patterns if ignore_patterns else '无'}")
            self._log_message(f"显示重复项: {show_duplicates}")
            
            # 解析忽略模式
            if isinstance(ignore_patterns, str):
                ignore_patterns = parse_ignore_patterns(ignore_patterns)
                self._log_message(f"已解析忽略模式: {ignore_patterns}")
            
            # 两遍式扫描：先按大小分组，再仅对大小匹配的文件计算哈希。
            # 这样可避免对不可能匹配的唯一大小文件进行昂贵的 MD5 计算。
            self._log_message(f"[步骤1/4] 正在扫描目录A - {dir_a}")
            if not self._check_pause_stop():
                self._log_message("操作已暂停或停止")
                return []
            size_map_a = self._scan_by_size(dir_a, ignore_patterns)
            if self._stop_requested:
                return []
            self._log_message(f"目录A扫描完成：{sum(len(v) for v in size_map_a.values())} 个文件，{len(size_map_a)} 个唯一大小")

            self._log_message(f"[步骤1/4] 正在扫描目录B - {dir_b}")
            if not self._check_pause_stop():
                self._log_message("操作已暂停或停止")
                return []
            size_map_b = self._scan_by_size(dir_b, ignore_patterns)
            if self._stop_requested:
                return []
            self._log_message(f"目录B扫描完成：{sum(len(v) for v in size_map_b.values())} 个文件，{len(size_map_b)} 个唯一大小")

            # 仅保留两侧都出现过的候选大小
            common_sizes = set(size_map_a.keys()) & set(size_map_b.keys())
            # 空文件不需要哈希比较
            common_sizes.discard(0)
            if not common_sizes:
                self._log_message("未找到大小相同且非空的候选文件")
                self._total_files = 0
                self._notify_progress()
                return []

            self._log_message(f"[步骤2/4] 大小候选集：{len(common_sizes)} 个共同大小，"
                              f"需哈希文件 {sum(len(size_map_a[s]) + len(size_map_b[s]) for s in common_sizes)} 个")

            self._total_files = sum(len(size_map_a[s]) + len(size_map_b[s]) for s in common_sizes)
            self._processed_files = 0  # 重置，让 _hash_candidates 从 0 开始计数
            self._notify_progress()  # 先推送一次基线，再开始哈希
            # 第二遍：仅对候选文件计算哈希
            hash_map_a = self._hash_candidates(size_map_a, common_sizes, label="A")
            if self._stop_requested:
                return []
            hash_map_b = self._hash_candidates(size_map_b, common_sizes, label="B")
            if self._stop_requested:
                return []

            self._log_message(f"[步骤3/4] 哈希映射完成：A {len(hash_map_a)} 组，B {len(hash_map_b)} 组")

            # 构建 (size, hash) -> [paths] 的最终映射
            file_map_a = {}
            for size in common_sizes:
                for path, h in hash_map_a.get(size, {}).items():
                    file_map_a.setdefault((size, h), []).append(path)
            file_map_b = {}
            for size in common_sizes:
                for path, h in hash_map_b.get(size, {}).items():
                    file_map_b.setdefault((size, h), []).append(path)

            same_files = []
            found_count = 0
            
            # 查找相同文件
            self._log_message(f"[步骤4/4] 开始比对文件... (目录A: {len(file_map_a)}组, 目录B: {len(file_map_b)}组)")
            total_keys = len(file_map_a)
            processed_keys = 0

            for key in file_map_a:
                if not self._check_pause_stop():
                    self._log_message("操作已暂停或停止")
                    return []

                processed_keys += 1

                if key in file_map_b:
                    file_size = key[0]
                    file_hash = key[1]

                    # 记录找到匹配的文件组
                    self._log_message(f"[匹配] 找到相同文件组: 大小={file_size}字节, 哈希={file_hash[:8]}...")

                    for path_a in file_map_a[key]:
                        for path_b in file_map_b[key]:
                            found_count += 1
                            same_files.append((path_a, path_b))

                            # 实时记录发现的相同文件
                            self._log_message(f"  → 发现相同文件 #{found_count}: {os.path.basename(path_a)} ({file_size}字节)")
                            self._log_message(f"    A: {path_a}")
                            self._log_message(f"    B: {path_b}")

                # 进度更新：每 5 个 key 或最后一次
                if processed_keys % 5 == 0 or processed_keys == total_keys:
                    progress = (processed_keys / total_keys) * 100
                    self._log_message(f"[步骤4/4] 比对进度: {progress:.1f}% ({processed_keys}/{total_keys} 组)，已发现 {found_count} 对相同文件")
            
            # 过滤重复项（如果需要）
            final_files = same_files
            if not show_duplicates and same_files:
                self._log_message(f"[步骤4/4] 正在过滤重复项... 原始相同文件数: {len(same_files)}")
                filtered_files = []
                seen_pairs = set()
                
                filter_count = 0
                for pair in same_files:
                    # 使用排序后的元组来避免重复
                    sorted_pair = tuple(sorted(pair))
                    if sorted_pair not in seen_pairs:
                        seen_pairs.add(sorted_pair)
                        filtered_files.append(pair)
                    else:
                        filter_count += 1
                        # 记录被过滤的重复项
                        if filter_count <= 10:  # 最多记录10条过滤信息，避免日志过多
                            self._log_message(f"  [过滤] 重复项: {pair[0]} <-> {pair[1]}")
                
                if filter_count > 10:
                    self._log_message(f"  [过滤] ... 还有 {filter_count - 10} 个重复项被过滤")
                    
                final_files = filtered_files
                self._log_message(f"[步骤4/4] 重复项过滤完成！最终相同文件数: {len(final_files)} (过滤了 {filter_count} 个重复项)")
                
                # 最终结果日志
                self._log_message(f"[完成] 相同文件查找完成，过滤后共发现 {len(final_files)} 对相同文件")
            else:
                # 最终结果日志
                self._log_message(f"[完成] 相同文件查找完成，共发现 {len(same_files)} 对相同文件")
            
            # 总结信息
            self._log_message(f"========== 相同文件查找任务完成 ==========")
            self._log_message(f"比对目录: {dir_a} <-> {dir_b}")
            self._log_message(f"总计处理文件: {self._total_files} 个")
            self._log_message(f"最终发现相同文件: {len(final_files)} 对")
            self._log_message(f"=======================================\n")
            
            return final_files
            
        except Exception as e:
            self._log_message(f"[错误] 查找相同文件过程中发生错误: {str(e)}", "error")
            self._log_message("=======================================\n")
            return []
    
    def run_sync(self, dir_a: str, dir_b: str, sync_mode: str = "a_to_b", sync_delete: bool = False, ignore_patterns: Optional[List[str]] = None) -> bool:
        """
        运行同步任务
        
        Args:
            dir_a: 目录A
            dir_b: 目录B
            sync_mode: 同步模式 (a_to_b, b_to_a, two_way)
            sync_delete: 是否同步删除
            ignore_patterns: 忽略模式列表
        
        Returns:
            bool: 同步是否成功
        """
        if sync_mode == "a_to_b":
            return self.sync_one_way(dir_a, dir_b, sync_delete, ignore_patterns)
        elif sync_mode == "b_to_a":
            return self.sync_one_way(dir_b, dir_a, sync_delete, ignore_patterns)
        elif sync_mode == "two_way":
            return self.sync_two_way(dir_a, dir_b, sync_delete, ignore_patterns)
        else:
            self._log_message(f"不支持的同步模式: {sync_mode}", "error")
            return False
    
    def calculate_folder_sizes(self, root_dir, ignore_patterns=None):
        """
        计算指定目录下所有文件夹的大小
        
        Args:
            root_dir: 根目录路径
            ignore_patterns: 忽略模式列表
        
        Returns:
            list: 文件夹信息列表，每个元素包含文件夹名称、路径、大小、修改时间等信息
        """
        try:
            self._stop_requested = False
            self._pause_requested = False
            self._current_progress = 0
            self._processed_files = 0
            self._sync_log = []
            
            self._log_message(f"开始计算文件夹大小: {root_dir}")
            
            if not os.path.exists(root_dir):
                self._log_message(f"目录不存在: {root_dir}", "error")
                return []
            
            # 解析忽略模式
            if isinstance(ignore_patterns, str):
                ignore_patterns = parse_ignore_patterns(ignore_patterns)
            
            folder_sizes = []
            
            # 遍历所有子文件夹
            for dirpath, dirnames, filenames in os.walk(root_dir):
                if self._stop_requested:
                    self._log_message("操作已停止")
                    return []
                
                # 检查是否暂停
                while self._pause_requested and not self._stop_requested:
                    import time
                    time.sleep(0.5)
                
                if self._stop_requested:
                    return []
                
                # 过滤掉应该忽略的目录
                dirnames[:] = [d for d in dirnames 
                              if not should_ignore_file(os.path.join(dirpath, d), ignore_patterns)]
                
                # 计算当前文件夹的大小
                folder_size = 0
                file_count = 0
                
                for filename in filenames:
                    if should_ignore_file(os.path.join(dirpath, filename), ignore_patterns):
                        continue
                    
                    file_path = os.path.join(dirpath, filename)
                    try:
                        file_size = os.path.getsize(file_path)
                        folder_size += file_size
                        file_count += 1
                    except (FileNotFoundError, PermissionError):
                        pass
                
                # 获取文件夹信息
                folder_name = os.path.basename(dirpath)
                folder_modified_time = os.path.getmtime(dirpath)
                
                # 添加到结果列表
                folder_sizes.append({
                    "name": folder_name,
                    "path": dirpath,
                    "size": folder_size,
                    "file_count": file_count,
                    "modified_time": folder_modified_time,
                    "modified": datetime.fromtimestamp(folder_modified_time).strftime('%Y-%m-%d %H:%M:%S')
                })
                
                self._processed_files += 1
            
            # 按文件夹大小排序（从大到小）
            folder_sizes.sort(key=lambda x: x["size"], reverse=True)
            
            self._log_message(f"计算完成，共找到 {len(folder_sizes)} 个文件夹")
            return folder_sizes
            
        except Exception as e:
            self._log_message(f"计算文件夹大小时发生错误: {str(e)}", "error")
            return []
