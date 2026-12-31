#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
文件比较与复制工具函数
用于文件夹管理工具（Myfile）
"""

import os
import shutil
import hashlib
import logging
import tempfile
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
    """
    复制文件，支持覆盖选项

    覆盖时走「同目录临时文件 + os.replace」的原子替换。
    旧版先 os.remove(dest) 再复制，复制一旦失败（磁盘满、被占用、网络中断）
    原目标文件就永久丢了，而它可能是唯一还能读的副本。
    os.replace 在 Windows 上是原子操作，失败时目标文件原样保留。

    Args:
        source_path: 源文件路径
        dest_path: 目标文件路径
        overwrite: 是否覆盖已存在的文件

    Returns:
        bool: 复制是否成功
    """
    tmp_path = ""
    try:
        # 检查源文件是否存在
        if not os.path.exists(source_path):
            logging.error(f"源文件不存在: {source_path}")
            return False

        # 检查路径长度（Windows 限制 260 字符；临时名会再长一点，留出余量）
        if len(dest_path) > 240:
            logging.error(f"目标路径过长 ({len(dest_path)} 字符): {dest_path[:100]}...")
            return False

        # 确保目标目录存在
        dest_dir = os.path.dirname(dest_path)
        if dest_dir:
            try:
                os.makedirs(dest_dir, exist_ok=True)
            except Exception as e:
                logging.error(f"创建目标目录失败: {dest_dir}: {str(e)}")
                return False
        
        # 检查目标文件是否存在
        if os.path.exists(dest_path) and not overwrite:
            logging.warning(f"目标文件已存在，不覆盖: {dest_path}")
            return False

        # 临时文件必须和目标同目录，否则 os.replace 退化成跨卷复制，原子性就没了
        fd, tmp_path = tempfile.mkstemp(
            prefix=".fm_copy_", suffix=".tmp", dir=dest_dir or None)
        os.close(fd)
        try:
            # copy2 保留 mtime：同步时「谁更新」靠修改时间判定，时间丢了会反复覆盖
            shutil.copy2(source_path, tmp_path)
            os.replace(tmp_path, dest_path)
            tmp_path = ""
        except Exception as e:
            logging.error(f"文件复制失败 {source_path} -> {dest_path}: {str(e)}")
            return False

        logging.info(f"文件复制成功: {source_path} -> {dest_path}")
        return True
    except Exception as e:
        logging.error(f"文件复制异常 {source_path} -> {dest_path}: {str(e)}")
        return False
    finally:
        # 半成品临时文件不能留在用户目录，否则下次扫描会把它当成真实文件
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def delete_file(file_path: str) -> bool:
    """
    删除文件

    注意：这里是永久删除，不进回收站。cleaner.py 的清理流程走它自己的
    shutil.rmtree / move_to_recycle_bin，并不调用本函数；需要可恢复的删除
    请显式使用回收站接口，不要指望本函数。

    Args:
        file_path: 文件路径
    
    Returns:
        bool: 删除是否成功
    """
    try:
        os.remove(file_path)
        logging.info(f"文件删除成功: {file_path}")
        return True
    except Exception as e:
        logging.error(f"文件删除失败 {file_path}: {str(e)}")
        return False


def delete_directory(dir_path: str) -> bool:
    """
    删除目录

    不校验基准目录：调用方必须先确认 dir_path 确定属于本次操作范围，
    否则一个算错的相对路径（"." / "C:\\"）就会递归清空整棵目录。

    Args:
        dir_path: 目录路径
    
    Returns:
        bool: 删除是否成功
    """
    try:
        shutil.rmtree(dir_path)
        logging.info(f"目录删除成功: {dir_path}")
        return True
    except Exception as e:
        logging.error(f"目录删除失败 {dir_path}: {str(e)}")
        return False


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