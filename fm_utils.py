#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
文件比较与复制工具函数
用于文件夹管理工具（Myfile）
"""

import os
import hashlib
import logging
from datetime import datetime
from typing import Optional, List


def get_file_hash(file_path: str, block_size: int = 1048576) -> Optional[str]:
    """
    计算文件的MD5哈希值，用于文件内容比较

    Args:
        file_path: 文件路径
        block_size: 读取块大小，默认1MB，大块提高I/O效率

    Returns:
        str: 文件的MD5哈希值
    """
    hasher = hashlib.md5()
    try:
        with open(file_path, 'rb') as file:
            buf = file.read(block_size)
            while len(buf) > 0:
                hasher.update(buf)
                buf = file.read(block_size)
        return hasher.hexdigest()
    except Exception as e:
        logging.error(f"计算文件哈希值失败 {file_path}: {str(e)}")
        return None


def get_file_info(file_path: str, compute_hash: bool = False) -> Optional[dict]:
    """
    获取文件的基本信息
    
    Args:
        file_path: 文件路径
        compute_hash: 是否计算文件哈希值（默认为False，提高性能）
    
    Returns:
        dict: 包含文件名、大小、修改时间、哈希值（如果compute_hash=True）和路径的字典
    """
    try:
        stat_info = os.stat(file_path)
        hash_value = None
        if compute_hash:
            hash_value = get_file_hash(file_path)
            if hash_value is None:
                return None
        
        return {
            'name': os.path.basename(file_path),
            'size': stat_info.st_size,
            'mtime': stat_info.st_mtime,
            'hash': hash_value,
            'path': file_path
        }
    except Exception as e:
        logging.error(f"获取文件信息失败 {file_path}: {str(e)}")
        return None


def is_path_safe(path: str, base_dir: str) -> bool:
    """
    检查路径是否安全，防止路径遍历攻击

    Args:
        path: 要检查的路径
        base_dir: 基准目录（允许的根目录）

    Returns:
        bool: 路径是否安全
    """
    try:
        # 解析为绝对路径并规范化
        abs_path = os.path.abspath(path)
        abs_base = os.path.abspath(base_dir)
        # 确保路径在基准目录内（同时传入 abs_path 和 abs_base 才有效）
        common = os.path.commonpath([abs_path, abs_base])
        return common == abs_base
    except (ValueError, TypeError):
        # commonpath在不同驱动器时会抛出ValueError
        return False


def copy_file(source_path: str, dest_path: str, overwrite: bool = True) -> bool:
    """复制文件(覆盖场景原子替换)。

    实现在引擎层 `cleaner.atomic_copy`:
      - 先写同目录临时文件,再 `os.replace` 原子覆盖 —— 不会出现
        「先删目标再拷贝,拷到一半失败把旧文件也弄丢」的问题;
      - 临时文件的创建/清理也只发生在引擎层,符合「删除入口唯一」的约束
        (标准 §1.1:入口外不得出现 os.remove / unlink / rmtree)。

    延迟导入避免 fm_utils 与引擎在模块加载期互相依赖。
    """
    from cleaner import atomic_copy
    return atomic_copy(source_path, dest_path, overwrite=overwrite)


def should_ignore_file(file_path: str, ignore_patterns: Optional[List[str]]) -> bool:
    """
    检查文件是否应该被忽略
    
    Args:
        file_path: 文件路径
        ignore_patterns: 忽略模式列表，如 ['*.tmp', '*.bak']
    
    Returns:
        bool: 是否忽略该文件
    """
    import fnmatch
    
    if not ignore_patterns:
        return False
    
    file_name = os.path.basename(file_path)
    for pattern in ignore_patterns:
        if fnmatch.fnmatch(file_name, pattern):
            return True
    
    return False


def format_timestamp(timestamp: Optional[float] = None) -> str:
    """
    格式化时间戳
    
    Args:
        timestamp: 时间戳，None则使用当前时间
    
    Returns:
        str: 格式化的时间字符串
    """
    if timestamp is None:
        timestamp = datetime.now()
    elif isinstance(timestamp, (int, float)):
        timestamp = datetime.fromtimestamp(timestamp)
    
    return timestamp.strftime('%Y-%m-%d %H:%M:%S')


def setup_logging(log_file: str = "log.txt") -> None:
    """
    设置日志记录
    
    Args:
        log_file: 日志文件路径
    """
    # 创建logger
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)
    
    # 清除已有的handler
    if logger.handlers:
        for handler in logger.handlers:
            logger.removeHandler(handler)
    
    # 创建文件handler
    file_handler = logging.FileHandler(log_file, encoding='utf-8')
    file_handler.setLevel(logging.INFO)
    
    # 创建控制台handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    
    # 定义日志格式
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)
    
    # 添加handler
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)


def parse_ignore_patterns(patterns_str: str) -> List[str]:
    """
    解析忽略模式字符串
    
    Args:
        patterns_str: 模式字符串，如 "*.tmp, *.bak"
    
    Returns:
        list: 模式列表
    """
    if not patterns_str:
        return []
    
    # 分割并去除空白字符
    patterns = [p.strip() for p in patterns_str.split(',')]
    # 过滤空字符串
    return [p for p in patterns if p]


def compare_files(file1: str, file2: str) -> bool:
    """
    比较两个文件是否相同
    首先比较文件大小，不同则直接返回False
    相同则计算哈希值进行确认
    
    Args:
        file1: 文件1路径
        file2: 文件2路径
    
    Returns:
        bool: 文件是否相同
    """
    try:
        stat1 = os.stat(file1)
        stat2 = os.stat(file2)
        
        if stat1.st_size != stat2.st_size:
            return False
        
        hash1 = get_file_hash(file1)
        if hash1 is None:
            return False
        
        hash2 = get_file_hash(file2)
        if hash2 is None:
            return False
        
        return hash1 == hash2
    except Exception as e:
        logging.error(f"文件比较失败 {file1} 和 {file2}: {str(e)}")
        return False