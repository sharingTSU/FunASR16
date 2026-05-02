#!/usr/bin/env python3
# -*- encoding: utf-8 -*-
"""
Bytecode-level probe for tracing function calls and parameters.
Uses sys.settrace and sys.addaudithook for comprehensive tracing.
Usage: python bytecode_probe.py user_script.py
"""

import sys
import os
import traceback
import dis
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
import inspect
from collections import defaultdict


class EnhancedBytecodeProbe:
    """
    Enhanced bytecode-level probe that uses multiple tracing techniques:
    1. sys.settrace for function call/return tracing
    2. sys.addaudithook for low-level event tracing
    3. Custom bytecode analysis for parameter tracking
    """
    
    def __init__(self, log_file: str = "trace.log"):
        self.log_file = log_file
        self.log_handle = open(log_file, 'w', encoding='utf-8')
        self.indent_level = 0
        self.call_stack = []
        self.hotwords_trail = []
        self.audit_events = []
        self.known_hotwords_locations = set()
        
    def log(self, message: str, level: str = "INFO"):
        """Write a message to the log file with timestamp."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")
        indent = "  " * self.indent_level
        self.log_handle.write(f"[{timestamp}] [{level}] {indent}{message}\n")
        self.log_handle.flush()
        
    def format_value(self, value: Any, max_depth: int = 4, current_depth: int = 0) -> str:
        """Format a value for logging, handling nested structures."""
        if current_depth > max_depth:
            return "..."
        
        if value is None:
            return "None"
        elif isinstance(value, bool):
            return str(value)
        elif isinstance(value, (int, float)):
            return str(value)
        elif isinstance(value, str):
            if len(value) > 200:
                return f"'{value[:200]}...' (len={len(value)})"
            return f"'{value}'"
        elif isinstance(value, bytes):
            return f"<bytes len={len(value)}>"
        elif isinstance(value, list):
            if not value:
                return "[]"
            items = ", ".join(self.format_value(v, max_depth, current_depth + 1) for v in value[:10])
            if len(value) > 10:
                items += ", ..."
            return f"[{items}] (len={len(value)})"
        elif isinstance(value, tuple):
            if not value:
                return "()"
            items = ", ".join(self.format_value(v, max_depth, current_depth + 1) for v in value[:10])
            if len(value) > 10:
                items += ", ..."
            return f"({items}) (len={len(value)})"
        elif isinstance(value, dict):
            if not value:
                return "{}"
            items = []
            for i, (k, v) in enumerate(value.items()):
                if i >= 10:
                    items.append("...")
                    break
                key_str = self.format_value(k, max_depth, current_depth + 1)
                val_str = self.format_value(v, max_depth, current_depth + 1)
                items.append(f"{key_str}: {val_str}")
            return f"{{{', '.join(items)}}} (len={len(value)})"
        elif hasattr(value, '__class__'):
            class_name = value.__class__.__name__
            module = value.__class__.__module__
            return f"<{module}.{class_name} object at {hex(id(value))}>"
        else:
            return str(value)
    
    def find_hotwords_in_object(self, obj: Any, path: str = "", visited: set = None) -> List[Tuple[str, Any]]:
        """Recursively search for hotwords in any object."""
        if visited is None:
            visited = set()
        
        obj_id = id(obj)
        if obj_id in visited:
            return []
        visited.add(obj_id)
        
        results = []
        
        if isinstance(obj, dict):
            for key, value in obj.items():
                key_str = str(key).lower()
                if 'hotword' in key_str:
                    results.append((f"{path}.{key}" if path else str(key), value))
                results.extend(self.find_hotwords_in_object(value, f"{path}.{key}" if path else str(key), visited))
        
        elif isinstance(obj, (list, tuple)):
            for i, item in enumerate(obj):
                results.extend(self.find_hotwords_in_object(item, f"{path}[{i}]", visited))
        
        elif hasattr(obj, '__dict__'):
            for key, value in obj.__dict__.items():
                key_str = key.lower()
                if 'hotword' in key_str:
                    results.append((f"{path}.{key}" if path else key, value))
                results.extend(self.find_hotwords_in_object(value, f"{path}.{key}" if path else key, visited))
        
        return results
    
    def extract_hotwords_from_locals(self, frame_locals: Dict) -> List[Tuple[str, Any]]:
        """Extract all hotwords-related values from local variables."""
        results = []
        
        for var_name, var_value in frame_locals.items():
            var_name_lower = var_name.lower()
            if 'hotword' in var_name_lower:
                results.append((var_name, var_value))
            
            found = self.find_hotwords_in_object(var_value, var_name)
            results.extend(found)
        
        return results
    
    def audit_hook(self, event: str, *args):
        """Audit hook for low-level event tracing."""
        try:
            if 'hotword' in event.lower():
                self.log(f"[AUDIT EVENT] {event}: {self.format_value(args)}", "AUDIT")
                self.audit_events.append({'event': event, 'args': args})
            
            if event == 'function.__call__':
                if len(args) >= 2:
                    func_obj = args[0]
                    call_args = args[1]
                    
                    func_name = getattr(func_obj, '__name__', str(func_obj))
                    hotwords_found = self.find_hotwords_in_object(call_args)
                    
                    if hotwords_found:
                        for path, value in hotwords_found:
                            self.log("=" * 80, "HOTWORDS")
                            self.log(f"[HOTWORDS via AUDIT] Function: {func_name}", "HOTWORDS")
                            self.log(f"  Location: {path}", "HOTWORDS")
                            self.log(f"  Value: {self.format_value(value, max_depth=6)}", "HOTWORDS")
                            self.log("=" * 80, "HOTWORDS")
                            
                            self.hotwords_trail.append({
                                'function': func_name,
                                'source': 'audit',
                                'path': path,
                                'value': value,
                                'depth': self.indent_level
                            })
                            
        except Exception as e:
            pass
    
    def trace_function(self, frame, event, arg):
        """Trace function for sys.settrace."""
        try:
            func_name = frame.f_code.co_name
            filename = frame.f_code.co_filename
            lineno = frame.f_lineno
            
            if 'funasr' not in filename.lower() and 'user_script' not in filename.lower():
                return self.trace_function
            
            if event == 'call':
                arg_info = inspect.getargvalues(frame)
                args = arg_info.args
                locals_dict = arg_info.locals
                
                call_args = {}
                for arg_name in args:
                    if arg_name in locals_dict:
                        call_args[arg_name] = locals_dict[arg_name]
                
                hotwords_in_args = self.extract_hotwords_from_locals(locals_dict)
                
                func_identifier = f"{filename}:{lineno} - {func_name}"
                
                if hotwords_in_args:
                    for path, value in hotwords_in_args:
                        self.log("=" * 80, "HOTWORDS")
                        self.log(f"[HOTWORDS DETECTED] {func_identifier}", "HOTWORDS")
                        self.log(f"  Call stack depth: {self.indent_level}", "HOTWORDS")
                        self.log(f"  Variable: {path}", "HOTWORDS")
                        self.log(f"  Value: {self.format_value(value, max_depth=6)}", "HOTWORDS")
                        self.log("=" * 80, "HOTWORDS")
                        
                        location_key = f"{func_identifier}:{path}"
                        if location_key not in self.known_hotwords_locations:
                            self.known_hotwords_locations.add(location_key)
                            self.hotwords_trail.append({
                                'function': func_name,
                                'file': filename,
                                'line': lineno,
                                'source': 'settrace',
                                'path': path,
                                'value': value,
                                'depth': self.indent_level
                            })
                
                self.log(f"[CALL] {func_identifier}", "TRACE")
                if call_args:
                    for arg_name, arg_value in call_args.items():
                        formatted = self.format_value(arg_value)
                        if 'hotword' in arg_name.lower():
                            self.log(f"  [ARG] {arg_name} = {formatted} [HOTWORD RELATED]", "TRACE")
                        elif len(formatted) < 100:
                            self.log(f"  [ARG] {arg_name} = {formatted}", "TRACE")
                
                self.call_stack.append(func_identifier)
                self.indent_level += 1
                
                return self.trace_function
                
            elif event == 'return':
                if self.call_stack:
                    self.indent_level = max(0, self.indent_level - 1)
                    func_identifier = self.call_stack.pop()
                    
                    hotwords_in_return = self.find_hotwords_in_object(arg)
                    if hotwords_in_return:
                        for path, value in hotwords_in_return:
                            self.log("=" * 80, "HOTWORDS")
                            self.log(f"[HOTWORDS in RETURN] {func_identifier}", "HOTWORDS")
                            self.log(f"  Path: {path}", "HOTWORDS")
                            self.log(f"  Value: {self.format_value(value, max_depth=6)}", "HOTWORDS")
                            self.log("=" * 80, "HOTWORDS")
                    
                    if arg is not None:
                        formatted = self.format_value(arg)
                        if len(formatted) < 200:
                            self.log(f"[RETURN] {func_identifier} -> {formatted}", "TRACE")
                        else:
                            self.log(f"[RETURN] {func_identifier} -> <large value>", "TRACE")
                    
        except Exception as e:
            self.log(f"[TRACE ERROR] {e}", "ERROR")
            self.log(traceback.format_exc(), "ERROR")
            
        return self.trace_function
    
    def start(self):
        """Start the probe with all tracing mechanisms."""
        self.log("=" * 80)
        self.log("Enhanced Bytecode Probe Started")
        self.log(f"Log file: {self.log_file}")
        self.log(f"Python version: {sys.version}")
        self.log(f"Tracing modules: funasr, user_script")
        self.log("=" * 80)
        
        sys.addaudithook(self.audit_hook)
        sys.settrace(self.trace_function)
        
    def stop(self):
        """Stop the probe and generate summary."""
        sys.settrace(None)
        
        self.log("")
        self.log("=" * 80)
        self.log("PROBE SUMMARY")
        self.log("=" * 80)
        
        if self.hotwords_trail:
            self.log("")
            self.log("Hotwords Parameter Trail (by call hierarchy):")
            self.log("-" * 60)
            
            sorted_trail = sorted(self.hotwords_trail, key=lambda x: x.get('depth', 0))
            
            for i, entry in enumerate(sorted_trail):
                self.log(f"")
                self.log(f"  [{i+1}] Call Level: {entry.get('depth', 'N/A')}")
                self.log(f"      Function: {entry.get('function', 'N/A')}")
                if 'file' in entry:
                    self.log(f"      File: {entry.get('file', 'N/A')}")
                    self.log(f"      Line: {entry.get('line', 'N/A')}")
                self.log(f"      Source: {entry.get('source', 'N/A')}")
                self.log(f"      Variable Path: {entry.get('path', 'N/A')}")
                self.log(f"      Value: {self.format_value(entry.get('value'), max_depth=6)}")
                self.log("")
        else:
            self.log("")
            self.log("Note: No hotwords parameter was explicitly detected in function signatures.")
            self.log("      However, the probe will still trace all function calls and kwargs.")
            self.log("      Hotwords may be passed through **kwargs which are tracked in local variables.")
            self.log("")
            
        self.log("=" * 80)
        self.log("Bytecode Probe Finished")
        self.log("=" * 80)
        
        self.log_handle.close()
        
    def run_script(self, script_path: str):
        """Run the user script with tracing enabled."""
        if not os.path.exists(script_path):
            self.log(f"Error: Script file not found: {script_path}")
            return
            
        script_dir = os.path.dirname(os.path.abspath(script_path))
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
            
        funasr_dir = os.path.join(script_dir, "FunASR16")
        if os.path.exists(funasr_dir) and funasr_dir not in sys.path:
            sys.path.insert(0, funasr_dir)
            
        self.log(f"Running script: {script_path}")
        self.log(f"Working directory: {os.getcwd()}")
        self.log(f"sys.path: {[p for p in sys.path[:5] if 'funasr' in p.lower() or 'page4' in p.lower()]}")
        
        try:
            with open(script_path, 'r', encoding='utf-8') as f:
                script_code = f.read()
                
            self.log("")
            self.log("Script content:")
            self.log("-" * 40)
            for line_num, line in enumerate(script_code.split('\n'), 1):
                self.log(f"{line_num:3d}: {line}")
            self.log("-" * 40)
            self.log("")
            
            globals_dict = {
                '__name__': '__main__',
                '__file__': script_path,
                '__builtins__': __builtins__,
            }
            
            self.start()
            exec(compile(script_code, script_path, 'exec'), globals_dict)
            
        except Exception as e:
            self.log(f"[SCRIPT ERROR] {type(e).__name__}: {e}", "ERROR")
            self.log(traceback.format_exc(), "ERROR")
        finally:
            self.stop()


def main():
    if len(sys.argv) < 2:
        print("Usage: python bytecode_probe.py <user_script.py>")
        print("Example: python bytecode_probe.py user_script.py")
        sys.exit(1)
        
    script_path = sys.argv[1]
    
    probe = EnhancedBytecodeProbe(log_file="trace.log")
    probe.run_script(script_path)
    
    log_path = os.path.abspath('trace.log')
    print(f"\nTrace log written to: {log_path}")
    
    if os.path.exists(log_path):
        with open(log_path, 'r', encoding='utf-8') as f:
            content = f.read()
            if 'HOTWORDS' in content:
                print("\nHotwords parameter was detected in the trace!")
            else:
                print("\nNote: Hotwords parameter may be passed through kwargs.")
                print("      Check the trace.log for detailed function call information.")


if __name__ == '__main__':
    main()
