"""
Office document analyzer for detecting macros and suspicious content
"""
import logging
from typing import List, Dict, Any
import re

try:
    from oletools.olevba import VBA_Parser, TYPE_OLE, TYPE_OpenXML, TYPE_Word2003_XML, TYPE_MHTML
    OLETOOLS_AVAILABLE = True
except ImportError:
    OLETOOLS_AVAILABLE = False

logger = logging.getLogger(__name__)


class OfficeAnalyzer:
    """Office document analysis"""
    
    def analyze(self, file_path: str) -> Dict[str, Any]:
        """Analyzes Office document using oletools"""
        result = {
            "threats": [],
            "analysis_details": {},
            "macro_analysis": {}
        }
        
        if not OLETOOLS_AVAILABLE:
            result["analysis_details"]["office_analysis_error"] = "oletools library not installed, fallback to binary scanner"
            return self._legacy_analyze(file_path, result)
            
        try:
            vba_parser = VBA_Parser(file_path)
            
            if vba_parser.detect_vba_macros():
                result["macro_analysis"]["has_macros"] = True
                result["threats"].append("Office document contains VBA macros")
                
                # Extract all macros
                macros_source = ""
                for (filename, stream_path, vba_filename, vba_code) in vba_parser.extract_macros():
                    macros_source += vba_code + "\n"
                
                # Analyze using olevba's built-in analyzer
                analysis_results = vba_parser.analyze_macros()
                
                auto_exec_items = []
                suspicious_items = []
                ioc_items = []
                
                for kw_type, keyword, description in analysis_results:
                    if kw_type == 'AutoExec':
                        auto_exec_items.append(f"{keyword}: {description}")
                    elif kw_type == 'Suspicious':
                        suspicious_items.append(f"{keyword}: {description}")
                    elif kw_type == 'IOC':
                        ioc_items.append(f"{keyword}")
                
                if auto_exec_items:
                    result["macro_analysis"]["auto_execute"] = auto_exec_items
                    result["threats"].append(f"Auto-executing macros detected ({len(auto_exec_items)})")
                    
                if suspicious_items:
                    result["macro_analysis"]["suspicious_keywords"] = suspicious_items
                    result["threats"].append(f"Suspicious macro functions detected ({len(suspicious_items)})")
                    
                if ioc_items:
                    result["macro_analysis"]["iocs"] = ioc_items
                    result["threats"].append("IOCs (Network/File paths) identified in macro code")
            else:
                result["macro_analysis"]["has_macros"] = False
                
            vba_parser.close()
            
        except Exception as e:
            result["analysis_details"]["office_analysis_error"] = f"oletools error: {str(e)}"
            # Fallback to simple scan if oletools fails
            return self._legacy_analyze(file_path, result)
            
        return result

    def _legacy_analyze(self, file_path: str, result: Dict[str, Any]) -> Dict[str, Any]:
        """Fallback binary scan for missing oletools or malformed docs"""
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            macro_indicators = self._check_macro_indicators(content)
            if macro_indicators:
                result["macro_analysis"]["indicators_found"] = macro_indicators
                suspicious_macros = self._check_suspicious_macros(content)
                if suspicious_macros:
                    result["threats"].extend(suspicious_macros)
                    result["macro_analysis"]["suspicious_macros"] = suspicious_macros
            auto_execute = self._check_auto_execute(content)
            if auto_execute:
                result["threats"].extend(auto_execute)
                result["macro_analysis"]["auto_execute"] = auto_execute
        except Exception as e:
            result["analysis_details"]["office_legacy_analysis_error"] = str(e)
        return result
    
    def _check_macro_indicators(self, content: bytes) -> List[str]:
        """Checks for macro indicators"""
        indicators = []
        macro_keywords = [
            b'vbaProject', b'Macros', b'VBA', b'ThisDocument',
            b'Module', b'Class', b'Form'
        ]
        for keyword in macro_keywords:
            if keyword in content:
                indicators.append(keyword.decode('utf-8', errors='ignore'))
        return indicators
    
    def _check_suspicious_macros(self, content: bytes) -> List[str]:
        """Checks for suspicious macro functions"""
        suspicious = []
        dangerous_macros = [
            b'AutoOpen', b'AutoClose', b'AutoExec', b'AutoNew',
            b'Document_Open', b'Workbook_Open', b'CreateObject',
            b'Shell', b'Run', b'Execute', b'Kill', b'DeleteFile',
            b'DownloadFile', b'URLDownloadToFile', b'RegWrite'
        ]
        content_str = content.decode('utf-8', errors='ignore').lower()
        for macro in dangerous_macros:
            if macro.lower() in content_str:
                suspicious.append(f"Suspicious macro: {macro.decode('utf-8')}")
        return suspicious
    
    def _check_auto_execute(self, content: bytes) -> List[str]:
        """Checks for auto-execute functions"""
        auto_execute = []
        auto_keywords = [
            b'AutoOpen', b'AutoClose', b'AutoExec', b'AutoNew',
            b'Document_Open', b'Workbook_Open'
        ]
        content_str = content.decode('utf-8', errors='ignore').lower()
        for keyword in auto_keywords:
            if keyword.lower() in content_str:
                auto_execute.append(f"Auto-execute function: {keyword.decode('utf-8')}")
        return auto_execute
