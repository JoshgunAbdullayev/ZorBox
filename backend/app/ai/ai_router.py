from fastapi import APIRouter
from pydantic import BaseModel
from app.ai.local_llama import ask_llama

router = APIRouter()

class AnalyzeRequest(BaseModel):
    text: str

@router.post("/ai/analyze")
def analyze_text(request: AnalyzeRequest):
    prompt = f"""
Ты — модель анализа данных продукта.

Проанализируй текст:

"{request.text}"

Дай:

1) Оценку (0-100)

2) Объяснение

3) Рекомендации

Ответ верни в JSON формате.

"""
    result = ask_llama(prompt)
    return {"result": result}

