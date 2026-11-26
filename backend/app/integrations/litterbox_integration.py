"""
Litterbox Integration for Malware Analysis
Dynamic malware analysis using Litterbox platform
"""
import os
import logging
import requests
from typing import Optional, Dict, Any
from pathlib import Path
import json
import io
logger = logging.getLogger(__name__)
class LitterboxClient:
    """Client for Litterbox dynamic malware analysis API"""
    def __init__(self, base_url: str = "http://127.0.0.1:1337", api_key: Optional[str] = None):
        """
        Initialize Litterbox client
        Args:
            base_url: Base URL of Litterbox API
            api_key: Optional API key for authentication
        """
        self.base_url = base_url.rstrip('/')
        self.api_key = api_key
        self.enabled = True
        self.disable_reason: Optional[str] = None
        logger.info(f"Litterbox client initialized with URL: {self.base_url}")
    def _disable_integration(self, reason: str):
        if not reason:
            reason = "Litterbox integration disabled"
        if not self.disable_reason:
            self.disable_reason = reason
        if self.enabled:
            self.enabled = False
            logger.warning(f"Disabling Litterbox integration: {reason}")
    def _make_request(self, method: str, endpoint: str, **kwargs) -> Optional[Dict[str, Any]]:
        """Make HTTP request to Litterbox API"""
        url = f"{self.base_url}{endpoint}"
        headers = kwargs.pop('headers', {})
        headers.setdefault('Accept', 'application/json')
        if self.api_key:
            headers.setdefault('Authorization', f'Bearer {self.api_key}')
        try:
            logger.info(f"Litterbox {method} {url}")
            logger.debug(f"Headers: {headers}")
            response = requests.request(method, url, headers=headers, timeout=30, **kwargs)
            logger.info(f"Response status: {response.status_code}")
            response.raise_for_status()
            if response.status_code == 204 or not response.content:
                logger.info("Empty response from Litterbox")
                return {}
            result = response.json()
            logger.info(f"Litterbox response: {result}")
            return result
        except requests.exceptions.Timeout:
            logger.error("Litterbox request timeout after 30 seconds")
            self._disable_integration("Litterbox request timeout")
            return None
        except requests.exceptions.ConnectionError as e:
            logger.error(f"Litterbox connection error: cannot reach {url}")
            logger.error(f"Connection details: {e}")
            self._disable_integration(f"Cannot reach Litterbox API: {e}")
            return None
        except requests.exceptions.HTTPError as e:
            logger.error(f"Litterbox HTTP error {e.response.status_code}: {e.response.text}")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"Litterbox JSON decode error: {e}")
            logger.error(f"Response text: {response.text if 'response' in locals() else 'No response'}")
            return None
        except Exception as e:
            logger.error(f"Litterbox request error: {e}")
            import traceback
            logger.error(f"Traceback: {traceback.format_exc()}")
            return None
    def upload_and_analyze(self, file_path: str, description: str = "") -> Dict[str, Any]:
        """
        Upload file for dynamic analysis
        Args:
            file_path: Path to file to analyze
            description: Optional description
        Returns:
            Analysis result dictionary
        """
        if not self.enabled:
            return {
                "status": "disabled",
                "message": self.disable_reason or "Litterbox integration is disabled"
            }
        try:
            path = Path(file_path)
            if not path.exists():
                logger.error(f"File not found: {file_path}")
                return {
                    "status": "error",
                    "error": f"File not found: {file_path}"
                }
            with open(path, 'rb') as f:
                file_content = f.read()
            file_obj = io.BytesIO(file_content)
            files = {'file': (path.name, file_obj, 'application/octet-stream')}
            data = {}
            if description:
                data['description'] = description
            logger.info(f"Uploading file to Litterbox: {path.name} ({len(file_content)} bytes)")
            result = self._make_request('POST', '/upload', files=files, data=data)
            if not result:
                if not self.enabled:
                    return {
                        "status": "disabled",
                        "message": self.disable_reason or "Litterbox integration is disabled"
                    }
                return {
                    "status": "error",
                    "error": "Failed to upload file to Litterbox"
                }
            logger.info(f"Litterbox upload successful: {result}")
            return {
                "status": "completed",
                "litterbox_result": result,
                "provider": "Litterbox",
                "base_url": self.base_url
            }
        except Exception as e:
            logger.error(f"Litterbox analysis error: {e}")
            import traceback
            logger.error(f"Traceback: {traceback.format_exc()}")
            return {
                "status": "error",
                "error": str(e)
            }
    def get_results(self, hash_value: str) -> Dict[str, Any]:
        """
        Get analysis results by hash
        Args:
            hash_value: File hash to query
        Returns:
            Results dictionary
        """
        if not self.enabled:
            return {
                "status": "disabled",
                "message": "Litterbox integration is disabled"
            }
        try:
            result = self._make_request('GET', f'/api/results/{hash_value}/dynamic')
            return result if result else {
                "status": "error",
                "error": "Failed to retrieve results from Litterbox"
            }
        except Exception as e:
            logger.error(f"Litterbox get_results error: {e}")
            return {
                "status": "error",
                "error": str(e)
            }
def get_litterbox_client() -> Optional[LitterboxClient]:
    """Initialize and return Litterbox client from environment variables"""
    try:
        base_url = os.getenv("LITTERBOX_BASE_URL", "http://127.0.0.1:1337")
        api_key = os.getenv("LITTERBOX_API_KEY")
        return LitterboxClient(base_url=base_url, api_key=api_key)
    except Exception as e:
        logger.error(f"Failed to initialize Litterbox client: {e}")
        return None