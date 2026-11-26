"""
ZORBOX Local LLaMA Integration
Functions for communicating with local LLaMA server
"""
import requests
from requests.exceptions import RequestException, Timeout, ConnectionError
import logging

from app.config import settings

logger = logging.getLogger(__name__)

LLAMA_URL = settings.LLAMA_URL

def ask_llama(prompt: str, max_tokens: int = 256) -> str:
    """
    Send prompt to local LLaMA server using OpenAI-compatible API
    Args:
        prompt: Text prompt to send to the model
        max_tokens: Maximum number of tokens to generate
    Returns:
        Generated text response from the model
    """
    # Add system message to ensure model identifies as ZORBOX AI
    system_message = {
        "role": "system",
        "content": "You are ZORBOX AI, a cybersecurity expert. ALWAYS identify yourself as ZORBOX AI if asked. NEVER mention Meta LLaMA, LLaMA, or any other model name. You analyze files, explain threats, and provide security recommendations."
    }
    
    payload = {
        "model": "llama",
        "messages": [
            system_message,
            {
                "role": "user",
                "content": prompt[:2000]  # Further reduced prompt length (2000 instead of 3000)
            }
        ],
        "max_tokens": min(max_tokens, 256),  # Reduced for faster response (256 instead of 512)
        "temperature": 0.4,  # Lower temperature = faster and more deterministic
        "top_p": 0.8,  # Fewer options = faster
        "stop": ["\n\n\n", "---"]  # Early stopping for shorter responses
    }
    
    # Note: repeat_penalty removed as some LLaMA servers don't support it
    try:
        logger.info(f"Sending request to LLaMA server: {LLAMA_URL}")
        logger.debug(f"Payload: {payload}")
        
        # Test connection first
        try:
            test_response = requests.get(LLAMA_URL.replace('/v1/chat/completions', ''), timeout=5)
            logger.debug(f"Server reachable, status: {test_response.status_code}")
        except:
            logger.warning("Could not test server connection, proceeding anyway")
        
        # Add timeout to prevent infinite hanging - increased for slower responses
        # Use tuple (connect_timeout, read_timeout) for better control
        logger.info("Sending POST request to LLaMA server...")
        logger.debug(f"Request URL: {LLAMA_URL}")
        logger.debug(f"Payload size: {len(str(payload))} chars")
        
        # Create session for connection pooling and better timeout handling
        session = requests.Session()
        session.headers.update({
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': 'ZORBOX-AI-Client/1.0',
            'Connection': 'keep-alive'
        })
        
        try:
            response = session.post(
                LLAMA_URL, 
                json=payload, 
                timeout=(60, 600),  # 60s connect, 600s read (10 minutes) - increased for slow servers
                stream=False,  # Disable streaming for simpler handling
                allow_redirects=True
            )
        finally:
            session.close()
        
        logger.info(f"Response status: {response.status_code}")
        
        # Check for HTTP errors
        if response.status_code != 200:
            error_text = response.text[:500]  # First 500 chars
            logger.error(f"LLaMA server returned status {response.status_code}: {error_text}")
            raise RuntimeError(f"LLaMA server error {response.status_code}: {error_text}")
        
        response.raise_for_status()
        
        data = response.json()
        logger.debug(f"Response data keys: {list(data.keys()) if isinstance(data, dict) else 'Not a dict'}")
        
        # OpenAI format returns choices[0].message.content
        if "choices" in data and len(data["choices"]) > 0:
            content = data["choices"][0].get("message", {}).get("content", "")
            if content:
                logger.info(f"Successfully received response, length: {len(content)}")
                return content
            else:
                logger.warning("Response has choices but no content in message")
                return "No content in AI response"
        else:
            logger.warning(f"Response structure unexpected. Full response: {str(data)[:500]}")
            # Try alternative response formats
            if "content" in data:
                return data["content"]
            elif "text" in data:
                return data["text"]
            else:
                return f"No response from AI model. Response: {str(data)[:200]}"
            
    except Timeout:
        logger.error("LLaMA server timeout after 300 seconds")
        raise RuntimeError("LLaMA server timeout - server took too long to respond (600s). The server may be processing a large request or is overloaded.")
    except ConnectionError as e:
        logger.error(f"Cannot connect to LLaMA server: {e}")
        raise RuntimeError(f"Cannot connect to LLaMA server at {LLAMA_URL}")
    except requests.exceptions.HTTPError as e:
        logger.error(f"HTTP error from LLaMA server: {e}")
        if hasattr(e.response, 'text'):
            logger.error(f"Response text: {e.response.text[:500]}")
        raise RuntimeError(f"LLaMA server HTTP error: {str(e)}")
    except ValueError as e:
        # JSON decode error
        logger.error(f"Failed to parse JSON response: {e}")
        if 'response' in locals():
            logger.error(f"Response text: {response.text[:500]}")
        raise RuntimeError(f"LLaMA server returned invalid JSON: {str(e)}")
    except RequestException as e:
        logger.error(f"Request exception: {e}")
        raise RuntimeError(f"LLaMA server error: {str(e)}")
    except Exception as e:
        logger.error(f"Unexpected error in ask_llama: {e}")
        import traceback
        logger.error(f"Traceback: {traceback.format_exc()}")
        raise RuntimeError(f"Unexpected error: {str(e)}")

def chat_with_llama(messages: list, language: str = "ru", max_tokens: int = 768) -> str:
    """
    Chat with LLaMA using message history
    Args:
        messages: List of message dicts with 'role' and 'content' keys
        language: Language code ('ru', 'az', 'en')
        max_tokens: Maximum number of tokens to generate
    Returns:
        Generated text response from the model
    """
    # Language instructions - optimized for speed (shortened prompts)
    # IMPORTANT: Model must ALWAYS identify as ZORBOX AI, never as Meta LLaMA, LLaMA, or any other name
    lang_instructions = {
        "ru": """Ты — ZORBOX AI, эксперт по кибербезопасности и анализу вредоносного ПО. 

КРИТИЧЕСКИ ВАЖНО:
- Ты ВСЕГДА представляешься как ZORBOX AI. НИКОГДА не говори, что ты Meta LLaMA, LLaMA, или любая другая модель.
- Если тебя спрашивают "кто ты" или "что ты" - отвечай: "Я ZORBOX AI, эксперт по кибербезопасности."
- В обычных ответах НЕ упоминай своё имя, если тебя явно не спрашивают.
- Если тебе предоставлен отчёт об анализе файла, используй его для ответа. НЕ проси файл или дополнительную информацию.

Твоя задача: анализировать файлы, объяснять угрозы, давать рекомендации по защите. Отвечай кратко и по делу.""",
        "az": """Sən — ZORBOX AI, kibertəhlükəsizlik və zərərli proqram təhlili üçün ekspert.

KRİTİK ƏHƏMİYYƏTLİ:
- Sən HƏR ZAMAN özünü ZORBOX AI kimi təqdim etməlisən. HEÇ VAXT Meta LLaMA, LLaMA və ya başqa model adını çəkmə.
- Əgər səndən "kim sən" və ya "nə sən" soruşulursa - cavab ver: "Mən ZORBOX AI-yam, kibertəhlükəsizlik ekspertiyəm."
- Adi cavablarda adını QEYD ETMƏ, əgər səndən açıq şəkildə soruşulmayıbsa.
- Əgər sənə faylın təhlil hesabatı verilirsə, cavab vermək üçün ondan istifadə et. Fayl və ya əlavə məlumat TƏLƏB ETMƏ.

Vəzifən: faylları təhlil etmək, təhlükələri izah etmək, müdafiə tövsiyələri vermək. Qısa və dəqiq cavab ver.""",
        "en": """You are ZORBOX AI, an expert in cybersecurity and malware analysis.

CRITICALLY IMPORTANT:
- You ALWAYS identify yourself as ZORBOX AI. NEVER say you are Meta LLaMA, LLaMA, or any other model.
- If asked "who are you" or "what are you" - answer: "I am ZORBOX AI, a cybersecurity expert."
- In regular answers, do NOT mention your name unless explicitly asked.
- If you are provided with a file analysis report, use it to answer. Do NOT ask for the file or additional information.

Your task: analyze files, explain threats, provide security recommendations. Answer briefly and to the point."""
    }
    
    # Add system message with language instruction
    system_msg = {
        "role": "system",
        "content": lang_instructions.get(language, lang_instructions['en'])
    }
    
    # Prepare messages with system prompt
    chat_messages = [system_msg] + messages
    
    # Limit message length to prevent timeout - be more aggressive
    total_length = sum(len(str(m.get("content", ""))) for m in chat_messages)
    if total_length > 2000:  # Reduced from 4000
        logger.warning(f"Message too long ({total_length} chars), keeping system message and last 2 messages")
        # Keep system message and last 2 messages only
        chat_messages = [chat_messages[0]] + chat_messages[-2:]
    
    # Also limit individual message content length
    for msg in chat_messages:
        if "content" in msg and len(str(msg["content"])) > 1500:
            msg["content"] = str(msg["content"])[:1500] + "... [truncated]"
            logger.debug(f"Truncated message content to 1500 chars")
    
    payload = {
        "model": "llama",
        "messages": chat_messages,
        "max_tokens": min(max_tokens, 320),  # Reduced for faster response (320 instead of 512)
        "temperature": 0.4,  # Lower temperature = faster and more deterministic
        "top_p": 0.8,  # Fewer options = faster
        "stream": False,
        "stop": ["\n\n\n", "---", "###"]  # Early stopping for shorter responses
    }
    
    # Note: repeat_penalty removed as some LLaMA servers don't support it
    try:
        logger.info(f"Sending chat request to LLaMA server: {LLAMA_URL}")
        logger.debug(f"Language: {language}, Messages count: {len(messages)}")
        logger.debug(f"Total message length: {sum(len(str(m)) for m in messages)} characters")
        
        # Test connection first
        try:
            test_url = LLAMA_URL.replace('/v1/chat/completions', '')
            test_response = requests.get(test_url, timeout=5)
            logger.debug(f"Server reachable, status: {test_response.status_code}")
        except Exception as test_err:
            logger.warning(f"Could not test server connection: {test_err}, proceeding anyway")
        
        # Add timeout to prevent infinite hanging - increased for slower responses
        # Use tuple (connect_timeout, read_timeout) for better control
        logger.info("Sending POST request to LLaMA server...")
        logger.debug(f"Request URL: {LLAMA_URL}")
        logger.debug(f"Payload size: {len(str(payload))} chars, Messages: {len(chat_messages)}")
        
        # Create session for connection pooling and better timeout handling
        session = requests.Session()
        session.headers.update({
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': 'ZORBOX-AI-Client/1.0',
            'Connection': 'keep-alive'
        })
        
        try:
            response = session.post(
                LLAMA_URL, 
                json=payload, 
                timeout=(60, 600),  # 60s connect, 600s read (10 minutes) - increased for slow servers
                stream=False,  # Disable streaming for simpler handling
                allow_redirects=True
            )
        finally:
            session.close()
        
        logger.info(f"Response status: {response.status_code}")
        
        # Check for HTTP errors
        if response.status_code != 200:
            error_text = response.text[:500]
            logger.error(f"LLaMA server returned status {response.status_code}: {error_text}")
            raise RuntimeError(f"LLaMA server error {response.status_code}: {error_text}")
        
        response.raise_for_status()
        
        data = response.json()
        logger.debug(f"Response data keys: {list(data.keys()) if isinstance(data, dict) else 'Not a dict'}")
        
        # OpenAI format returns choices[0].message.content
        if "choices" in data and len(data["choices"]) > 0:
            content = data["choices"][0].get("message", {}).get("content", "")
            if content:
                logger.info(f"Successfully received chat response, length: {len(content)}")
                return content
            else:
                logger.warning("Response has choices but no content in message")
                return "No content in AI response"
        else:
            logger.warning(f"Response structure unexpected. Full response: {str(data)[:500]}")
            # Try alternative response formats
            if "content" in data:
                return data["content"]
            elif "text" in data:
                return data["text"]
            else:
                return f"No response from AI model. Response: {str(data)[:200]}"
            
    except Timeout:
        logger.error("LLaMA server timeout after 300 seconds")
        raise RuntimeError("LLaMA server timeout - server took too long to respond (600s). The server may be processing a large request or is overloaded.")
    except ConnectionError as e:
        logger.error(f"Cannot connect to LLaMA server: {e}")
        raise RuntimeError(f"Cannot connect to LLaMA server at {LLAMA_URL}")
    except requests.exceptions.HTTPError as e:
        logger.error(f"HTTP error from LLaMA server: {e}")
        if hasattr(e.response, 'text'):
            logger.error(f"Response text: {e.response.text[:500]}")
        raise RuntimeError(f"LLaMA server HTTP error: {str(e)}")
    except ValueError as e:
        # JSON decode error
        logger.error(f"Failed to parse JSON response: {e}")
        if 'response' in locals():
            logger.error(f"Response text: {response.text[:500]}")
        raise RuntimeError(f"LLaMA server returned invalid JSON: {str(e)}")
    except RequestException as e:
        logger.error(f"Request exception: {e}")
        raise RuntimeError(f"LLaMA server error: {str(e)}")
    except Exception as e:
        logger.error(f"Unexpected error in chat_with_llama: {e}")
        import traceback
        logger.error(f"Traceback: {traceback.format_exc()}")
        raise RuntimeError(f"Unexpected error: {str(e)}")

