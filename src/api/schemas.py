from pydantic import BaseModel, Field

class PredictRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)

class PredictResponse(BaseModel):
    label: str
    score: float