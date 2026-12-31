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
    get_file_info, get_file_hash, copy_file, delete_file, delete_directory,
    should_ignore_file, format_timestamp, parse_ignore_patterns,
    compare_files
)

# 文件系统时间戳的精度差异：FAT/exFAT 只存 2 秒粒度的修改时间，网络盘
# （SMB）也有几十毫秒的取整。小于这个阈值的差视为「同一个版本」，
# 否则每次同步都会把同一批文件来回重写一遍。
MTIME_TOLERANCE = 2.0

# 双向同步发现两边都改过时，冲突副本的后缀
CONFLICT_SUFFIX = ".conflict"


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
        self._log_file_handle: Optional[Any] = None
        self._log_file_path = ""  # 不额外写 log.txt，日志统一由主程序日志系统处理
        self._progress_callback: Optional[callable] = None
        self._log_callback: Optional[callable] = None
        self._delete_callback: Optional[callable] = None
        self._shutdown = False
        # 本次同步累计的失败条数；调用方据此判断「完成」还是「有失败项」
        self.error_count = 0
    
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
        """删除文件或空目录；外部回调可将路径移入回收站。"""
        if self._delete_callback is not None:
            try:
                return bool(self._delete_callback(path, is_dir))
            except Exception as exc:
                self._log_message(f"删除失败: {path}: {exc}", "error")
                return False
        try:
            if is_dir:
                os.rmdir(path)
            elif os.path.isfile(path):
                os.remove(path)
            else:
                return False
            return True
        except OSError as exc:
            self._log_message(f"删除失败: {path}: {exc}", "warning")
            return False
    
    def stop(self) -> None:
        """停止同步任务

        顺序很关键：_shutdown 一置位，_log_message 就直接 return，
        「同步任务已停止」这条日志会永远丢失，用户只看到界面停在半路。
        所以先记日志，再关开关。
        """
        self._log_message("同步任务已停止")
        self._shutdown = True
        self._stop_requested = True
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
        if log_type == "error":
            self.error_count += 1
            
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

    # ---------- 目录校验与扫描 ----------

    def _validate_sync_roots(self, source_dir: str, dest_dir: str, label_a: str = "源目录", label_b: str = "目标目录") -> bool:
        """同步前强制校验两侧目录。

        这里必须 fail-fast：同步后面的流程会「目标里有、源里没有 → 删除」。
        源目录一旦拼错（U 盘拔了、网络盘没映射、用户手滑少一级），
        源扫描结果为空，整个目标目录会被当成「多余文件」清空。
        """
        ok = True
        for label, path in ((label_a, source_dir), (label_b, dest_dir)):
            if not path:
                self._log_message(f"{label}未指定，同步已中止", "error")
                ok = False
                continue
            if not os.path.isdir(path):
                self._log_message(f"{label}不存在或不是目录，同步已中止: {path}", "error")
                ok = False
                continue
            try:
                os.listdir(path)  # 目录存在 != 可读，权限不足要在动手前发现
            except OSError as exc:
                self._log_message(f"{label}无法读取，同步已中止: {path}: {exc}", "error")
                ok = False
        if ok:
            try:
                same = os.path.samefile(source_dir, dest_dir)
            except (OSError, ValueError):
                same = os.path.normcase(os.path.abspath(source_dir)) == os.path.normcase(os.path.abspath(dest_dir))
            if same:
                self._log_message("源目录与目标目录是同一个目录，同步已中止", "error")
                ok = False
        return ok

    def _ensure_dest_dirs(self, dest_dir: str, rel_paths: List[str]) -> None:
        """按需创建目标子目录，保证空目录也能同步过去。

        只建不删：删除路径另有 sync_delete 且只在无错误时执行。
        """
        made: Set[str] = set()
        for rel_path in rel_paths:
            rel_dir = os.path.dirname(rel_path)
            if not rel_dir or rel_dir in made:
                continue
            target = os.path.join(dest_dir, rel_dir)
            if os.path.isdir(target):
                made.add(rel_dir)
                continue
            try:
                os.makedirs(target, exist_ok=True)
                made.add(rel_dir)
            except OSError as exc:
                self._log_message(f"创建目标子目录失败: {target}: {exc}", "error")
    
    def _scan_files(self, root_dir: str, ignore_patterns: Optional[List[str]] = None,
                    compute_hash: bool = False) -> Tuple[Dict[str, Dict[str, Any]], int]:
        """
        扫描目录中的所有文件

        Returns:
            (files_info, error_count)
            error_count > 0 表示有文件没能读到（权限不足、被独占、扫描中断），
            此时源清单可能是不完整的 —— 调用方绝不能用它做「多余文件」判定。

        Args:
            root_dir: 根目录路径
            ignore_patterns: 忽略模式列表
            compute_hash: 是否计算文件哈希值
        """
        files_info: Dict[str, Dict[str, Any]] = {}
        errors = 0

        if not root_dir:
            self._log_message("扫描目录为空，跳过", "error")
            return files_info, 1

        if not os.path.isdir(root_dir):
            # 目录不存在会得到空清单；如果被当成真清单用于删除，
            # 目标目录就会被整盘清空，所以这里必须记一条错误交给调用方判断。
            self._log_message(f"目录不存在或不是目录，扫描结果不可用: {root_dir}", "error")
            return files_info, 1

        skipped_dirs: List[str] = []

        def _on_error(exc):
            nonlocal errors
            errors += 1
            name = getattr(exc, "filename", "") or ""
            skipped_dirs.append(name)
            self._log_message(f"无法读取目录，扫描结果不完整: {name}: {exc}", "warning")

        for dirpath, dirnames, filenames in os.walk(root_dir, onerror=_on_error):
            # 过滤掉应该忽略的文件
            for filename in filenames:
                file_path = os.path.join(dirpath, filename)
                if not should_ignore_file(file_path, ignore_patterns):
                    # 计算相对路径作为键
                    rel_path = os.path.relpath(file_path, root_dir)
                    file_info = get_file_info(file_path, compute_hash=compute_hash)
                    if file_info:
                        files_info[rel_path] = file_info
                    else:
                        # 旧版静默丢弃：读不到的源文件在差异里「不存在」，
                        # sync_delete 就会把目标侧同名文件当多余文件删掉。
                        errors += 1
                        self._log_message(f"无法读取文件，已计入扫描错误: {file_path}", "warning")
            
            # 过滤掉应该忽略的目录
            dirnames[:] = [d for d in dirnames 
                          if not should_ignore_file(os.path.join(dirpath, d), ignore_patterns)]
            
            # 检查是否需要停止
            if self._stop_requested:
                return files_info, errors + 1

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
        
        if not root_dir or not os.path.isdir(root_dir):
            return dirs_set
        
        # 添加根目录本身
        dirs_set.add('.')

        def _on_error(exc):
            # 目录读不到的子树会「消失」，用来做删除判定时会误删
            self._log_message(f"无法读取目录（目录清单不完整）: {getattr(exc, 'filename', '')}: {exc}", "warning")
        
        for dirpath, dirnames, filenames in os.walk(root_dir, onerror=_on_error):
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

    @staticmethod
    def _mtime_equal(mtime_a: float, mtime_b: float, tolerance: float = MTIME_TOLERANCE) -> bool:
        """时间差在容忍范围内视为同一版本（FAT 2 秒粒度、网络盘取整）。"""
        try:
            return abs(float(mtime_a) - float(mtime_b)) < tolerance
        except (TypeError, ValueError):
            return False

    def _is_newer(self, mtime_new: float, mtime_old: float, tolerance: float = MTIME_TOLERANCE) -> bool:
        """明确更新才算更新；容忍范围内的差不算更新，避免来回覆盖。"""
        try:
            return float(mtime_new) - float(mtime_old) >= tolerance
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _conflict_path(dest_path: str) -> str:
        """为同名冲突生成不覆盖已有文件的副本路径。"""
        base, ext = os.path.splitext(dest_path)
        candidate = f"{base}{CONFLICT_SUFFIX}{ext}"
        index = 1
        while os.path.exists(candidate):
            candidate = f"{base}{CONFLICT_SUFFIX}.{index}{ext}"
            index += 1
        return candidate

    def _write_conflict_copy(self, source_path: str, dest_path: str) -> Optional[str]:
        """把被覆盖的一侧内容另存为 .conflict 副本，返回副本路径。"""
        conflict_path = self._conflict_path(dest_path)
        if copy_file(source_path, conflict_path, overwrite=False):
            self._log_message(f"已生成冲突副本: {conflict_path}", "warning")
            return conflict_path
        self._log_message(f"生成冲突副本失败，已放弃覆盖原文件: {dest_path}", "error")
        return None

    def sync_one_way(self, source_dir: str, dest_dir: str, sync_delete: bool = False, ignore_patterns: Optional[List[str]] = None) -> bool:
        """
        单向同步
        
        Args:
            source_dir: 源目录
            dest_dir: 目标目录
            sync_delete: 是否同步删除
            ignore_patterns: 忽略模式列表
        
        Returns:
            bool: 同步是否成功（有失败项时仍会做完其余文件，但返回 False）
        """
        try:
            self._stop_requested = False
            self._pause_requested = False
            self._current_progress = 0
            self._processed_files = 0
            self._sync_log = []
            self.error_count = 0
            
            self._log_message(f"开始同步: {source_dir} -> {dest_dir}")
            
            # 解析忽略模式
            if isinstance(ignore_patterns, str):
                ignore_patterns = parse_ignore_patterns(ignore_patterns)

            # 第一步永远先校验目录，别等扫描完才发现源目录是空的
            if not self._validate_sync_roots(source_dir, dest_dir):
                return False
            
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
            
            # 计算总文件数（包括源文件处理和删除操作）
            delete_count = sum(1 for rel_path in dest_files if rel_path not in source_files)
            self._total_files = len(source_files) + (delete_count if sync_delete else 0)
            
            # 执行同步
            operations = 0
            failures = 0
            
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
                        failures += 1
                        self._log_message(f"复制失败，已跳过该文件: {rel_path}", "error")
                else:
                    # 文件存在，检查是否需要更新
                    dest_info = dest_files[rel_path]
                    if (self._is_newer(source_info['mtime'], dest_info['mtime'])
                            or source_info['size'] != dest_info['size']):
                        self._log_message(f"更新文件: {rel_path}")
                        self._current_file = rel_path
                        if copy_file(source_info['path'], dest_path, overwrite=True):
                            operations += 1
                        else:
                            failures += 1
                            self._log_message(f"更新失败，已跳过该文件: {rel_path}", "error")
                
                self._processed_files += 1
                self._notify_progress()

            # 1.5 空目录：目标缺的子目录补出来（否则空目录永远同步不过去）
            self._ensure_dest_dirs(dest_dir, list(source_files.keys()))
            
            # 2. 同步删除（如果启用）- 删除多余的文件和文件夹
            if sync_delete:
                # 扫描有错误时源清单不完整，「目标有、源没有」可能是假象，
                # 这时一律不删：删除不可逆，宁可这轮少删也不能删错。
                if source_errors or dest_errors:
                    self._log_message(
                        f"扫描发现 {source_errors + dest_errors} 处读取错误，源清单可能不完整，"
                        f"本轮跳过同步删除（仅报告差异，不删任何文件）", "error")
                    for rel_path in sorted(dest_files):
                        if rel_path not in source_files:
                            self._log_message(f"  [仅目标存在] {rel_path}", "warning")
                else:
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
                                else:
                                    failures += 1
                        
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
                            else:
                                failures += 1
            
            self._current_file = ""
            self._processed_files = self._total_files
            self._notify_progress()
            if failures:
                self._log_message(f"同步完成，但有 {failures} 项失败。执行操作数: {operations}", "error")
                return False
            self._log_message(f"同步完成。执行操作数: {operations}")
            return True
            
        except Exception as e:
            self._log_message(f"同步过程中发生错误: {str(e)}", "error")
            return False
    
    def sync_two_way(self, dir_a: str, dir_b: str, sync_delete: bool = False, ignore_patterns: Optional[List[str]] = None) -> bool:
        """
        双向同步
        
        Args:
            dir_a: 目录A
            dir_b: 目录B
            sync_delete: 是否同步删除（双向模式下只报告差异，不删除）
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
            self.error_count = 0
            
            self._log_message(f"开始双向同步: {dir_a} ↔ {dir_b}")
            
            # 解析忽略模式
            if isinstance(ignore_patterns, str):
                ignore_patterns = parse_ignore_patterns(ignore_patterns)

            if not self._validate_sync_roots(dir_a, dir_b, "目录A", "目录B"):
                return False
            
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

            if errors_a or errors_b:
                # 双向同步会互相复制，清单不完整就会把「没读到」当成「那边没有」，
                # 从而复制出一堆半截状态。这里直接停手，让用户处理权限问题。
                self._log_message(
                    f"扫描发现 {errors_a + errors_b} 处读取错误，清单不完整，双向同步已中止"
                    f"（未做任何复制或删除）", "error")
                return False
            
            # 计算总文件数
            self._total_files = len(files_a) + len(files_b)
            
            # 执行双向同步
            operations = 0
            failures = 0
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
                        failures += 1
                        self._log_message(f"复制失败，已跳过该文件: {rel_path}", "error")
                else:
                    # 两边都有：时间戳在容忍范围内视为同一版本
                    info_b = files_b[rel_path]
                    if self._mtime_equal(info_a['mtime'], info_b['mtime']):
                        if info_a['size'] != info_b['size']:
                            # 时间相同但大小不同：无法判断哪边是对的，
                            # 静默挑一边覆盖就会丢失另一边的版本。
                            # 这里不覆盖任何一侧，只把冲突记下来并留证据副本。
                            conflicts.append(rel_path)
                            self._log_message(
                                f"冲突（时间相同但大小不同，两侧均保持原样）: {rel_path}", "warning")
                            self._write_conflict_copy(
                                info_b['path'], os.path.join(dir_b, rel_path))
                            failures += 1
                    elif self._is_newer(info_a['mtime'], info_b['mtime']):
                        # A明确更新：把B的旧版留成冲突副本再覆盖，
                        # 万一「更新」判错了，用户还能找回被覆盖的内容。
                        dest_path = os.path.join(dir_b, rel_path)
                        self._log_message(f"更新: {rel_path}")
                        self._current_file = f"A→B: {rel_path}"
                        backup = self._write_conflict_copy(info_b['path'], dest_path)
                        if backup is None and os.path.exists(dest_path):
                            failures += 1
                            self._log_message(f"旧版备份失败，未覆盖: {rel_path}", "error")
                        elif copy_file(info_a['path'], dest_path, overwrite=True):
                            operations += 1
                        else:
                            failures += 1
                            self._log_message(f"更新失败，已跳过该文件: {rel_path}", "error")
                    # 否则 B 较新，留到 B→A 阶段处理
                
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
                        failures += 1
                        self._log_message(f"复制失败，已跳过该文件: {rel_path}", "error")
                else:
                    # 两边都有，检查是否需要更新
                    info_a = files_a[rel_path]
                    if self._is_newer(info_b['mtime'], info_a['mtime']):
                        # B较新，复制到A
                        dest_path = os.path.join(dir_a, rel_path)
                        self._log_message(f"更新: {rel_path}")
                        self._current_file = f"B→A: {rel_path}"
                        backup = self._write_conflict_copy(info_a['path'], dest_path)
                        if backup is None and os.path.exists(dest_path):
                            failures += 1
                            self._log_message(f"旧版备份失败，未覆盖: {rel_path}", "error")
                        elif copy_file(info_b['path'], dest_path, overwrite=True):
                            operations += 1
                        else:
                            failures += 1
                            self._log_message(f"更新失败，已跳过该文件: {rel_path}", "error")
                
                self._processed_files += 1
                self._notify_progress()

            # 2.5 空目录：两侧互相补齐，避免只同步了文件而丢掉目录结构
            self._ensure_dest_dirs(dir_b, list(files_a.keys()))
            self._ensure_dest_dirs(dir_a, list(files_b.keys()))
            
            # 3. 同步删除（如果启用）- 优化后的安全策略
            if sync_delete:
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
                self._log_message(f"发现 {len(conflicts)} 个文件冲突（已保留冲突副本）", "warning")
                for conflict in conflicts[:10]:
                    self._log_message(f"冲突文件: {conflict}", "warning")
                if len(conflicts) > 10:
                    self._log_message(f"... 还有{len(conflicts) - 10}个冲突文件", "warning")
            
            self._current_file = ""
            self._processed_files = self._total_files
            self._notify_progress()
            if failures:
                self._log_message(f"双向同步结束，有 {failures} 项失败。共执行 {operations} 个操作", "error")
                return False
            self._log_message(f"双向同步完成。共执行 {operations} 个操作")
            return True
            
        except Exception as e:
            self._log_message(f"双向同步过程中发生错误: {str(e)}", "error")
            return False
    
    def _scan_by_size(self, root_dir: str, ignore_patterns: Optional[List[str]] = None) -> Dict[int, List[str]]:
        """
        按文件大小快速扫描目录，返回 {size: [paths]}。
        不计算哈希，仅做 os.stat，用于 find_same_files 的第一遍筛选。
        """
        result: Dict[int, List[str]] = {}
        if not root_dir or not os.path.isdir(root_dir):
            return result

        def _on_error(exc):
            self._log_message(f"无法读取目录（候选清单不完整）: {getattr(exc, 'filename', '')}: {exc}", "warning")

        for dirpath, dirnames, filenames in os.walk(root_dir, onerror=_on_error):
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

        compute_hash=True 时按 MD5 判定（不看修改时间）；默认按「大小 + 修改时间」。

        ⚠ 已知边界：默认模式会漏判「同一毫秒内写出的同大小文件」（实测两个 3 字节
        文件 mtime 完全相等却内容不同，被判为「相同」）。需要准确判定时请传
        compute_hash=True —— 界面上的「按内容(MD5,准)」开关就是干这个的。
        """
        if isinstance(ignore_patterns, str):
            ignore_patterns = parse_ignore_patterns(ignore_patterns)
        self._stop_requested = False
        self._pause_requested = False
        self.error_count = 0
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
            self.error_count = 0
            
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
            self.error_count = 0
            
            self._log_message(f"开始计算文件夹大小: {root_dir}")
            
            if not root_dir or not os.path.isdir(root_dir):
                self._log_message(f"目录不存在或不是目录: {root_dir}", "error")
                return []
            
            # 解析忽略模式
            if isinstance(ignore_patterns, str):
                ignore_patterns = parse_ignore_patterns(ignore_patterns)
            
            folder_sizes = []
            skipped = 0

            def _on_error(exc):
                nonlocal skipped
                skipped += 1
                self._log_message(f"无法读取目录，已跳过: {getattr(exc, 'filename', '')}: {exc}", "warning")
            
            # 遍历所有子文件夹
            for dirpath, dirnames, filenames in os.walk(root_dir, onerror=_on_error):
                if self._stop_requested:
                    self._log_message("操作已停止")
                    return []
                
                # 检查是否暂停
                while self._pause_requested and not self._stop_requested:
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
                    except OSError:
                        # 单个文件读不到只跳过它本身：旧版只吞 FileNotFound/Permission
                        # 两种异常，其它 OSError（如条目在遍历中被删、路径过长）
                        # 会冒泡到外层，把整个统计结果直接清空成 []。
                        skipped += 1
                
                # 获取文件夹信息：这里单独兜底，一个目录 stat 失败不该让整次统计归零
                folder_name = os.path.basename(dirpath)
                try:
                    folder_modified_time = os.path.getmtime(dirpath)
                except OSError as exc:
                    skipped += 1
                    self._log_message(f"无法获取文件夹修改时间，已跳过该目录: {dirpath}: {exc}", "warning")
                    continue
                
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
            
            if skipped:
                self._log_message(f"计算完成，共找到 {len(folder_sizes)} 个文件夹（跳过 {skipped} 项无法读取）", "warning")
            else:
                self._log_message(f"计算完成，共找到 {len(folder_sizes)} 个文件夹")
            return folder_sizes
            
        except Exception as e:
            self._log_message(f"计算文件夹大小时发生错误: {str(e)}", "error")
            return []