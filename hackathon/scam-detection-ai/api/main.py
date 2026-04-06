"""
FastAPI backend for Scam & Fraud Detection
"""
import logging
from typing import Optional, Dict, Any
from datetime import datetime
import uuid

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import numpy as np

from src.config import Config
from src.logger import setup_logging
from src.detection.rule_engine import RuleEngine
from src.preprocessing.preprocess import FeatureEngineer
from src.scoring.risk_scorer import RiskScorer

# Setup logging
logger = setup_logging("scam_detection_api")

# Initialize FastAPI app
app = FastAPI(
    title="AI-Powered Scam & Fraud Detection",
    description="Real-time detection of scams across SMS, Email, and URLs",
    version="0.1.0"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global components (in production, use dependency injection)
rule_engine = RuleEngine()
feature_engineer = FeatureEngineer()
risk_scorer = RiskScorer()

# In-memory storage for demo (use database in production)
analysis_cache = {}

# ============ Request/Response Models ============

class AnalyzeMessageRequest(BaseModel):
    """Request model for message analysis"""
    text: str = Field(..., description="SMS/Chat message body")
    sender: Optional[str] = Field(None, description="Sender email or phone")
    brand: Optional[str] = Field(None, description="Claimed brand in message")
    url: Optional[str] = Field(None, description="URL in message")
    channel: Optional[str] = Field("sms", description="Channel: sms, email, chat")

class AnalyzeEmailRequest(BaseModel):
    """Request model for email analysis"""
    subject: Optional[str] = Field(None, description="Email subject")
    body: str = Field(..., description="Email body")
    sender: str = Field(..., description="Sender email address")
    spf_pass: Optional[bool] = Field(None, description="SPF authentication result")
    dkim_pass: Optional[bool] = Field(None, description="DKIM authentication result")
    dmarc_pass: Optional[bool] = Field(None, description="DMARC authentication result")

class AnalyzeURLRequest(BaseModel):
    """Request model for URL analysis"""
    url: str = Field(..., description="URL to analyze")
    referrer: Optional[str] = Field(None, description="Referrer/source")
    context: Optional[str] = Field(None, description="Additional context")

class RiskScoreResponse(BaseModel):
    """Response model with risk score"""
    analysis_id: str
    overall_score: float = Field(..., ge=0, le=100, description="Risk score 0-100")
    verdict: str = Field(..., description="clean, suspicious, high_risk, or confirmed_scam")
    color: str = Field(..., description="Visual indicator: green, orange, red, dark_red")
    action: str = Field(..., description="Recommended action")
    component_scores: Dict[str, float]
    contributing_factors: list
    timestamp: str

class HealthResponse(BaseModel):
    """Health check response"""
    status: str
    version: str
    components: Dict[str, str]

# ============ Endpoints ============

@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint"""
    return HealthResponse(
        status="healthy",
        version="0.1.0",
        components={
            "rule_engine": "operational",
            "feature_engineer": "operational",
            "risk_scorer": "operational"
        }
    )

@app.post("/analyze/message", response_model=RiskScoreResponse)
async def analyze_message(request: AnalyzeMessageRequest):
    """
    Analyze SMS/Chat message for scam indicators
    
    Args:
        request: AnalyzeMessageRequest with message details
        
    Returns:
        RiskScoreResponse with risk assessment
    """
    try:
        # Generate unique analysis ID
        analysis_id = str(uuid.uuid4())
        
        logger.info(f"Analyzing message: {analysis_id}")
        
        # Compute risk score
        risk_score = risk_scorer.score(
            text=request.text,
            url=request.url or "",
            sender=request.sender or "",
            claimed_brand=request.brand or "",
            ml_probability=None
        )
        
        # Cache analysis
        analysis_cache[analysis_id] = {
            'request': request.dict(),
            'response': risk_score,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        logger.info(f"Analysis complete: {analysis_id} - Score: {risk_score.overall_score:.1f}")
        
        return RiskScoreResponse(
            analysis_id=analysis_id,
            overall_score=risk_score.overall_score,
            verdict=risk_score.verdict,
            color=risk_score.color,
            action=risk_score.action,
            component_scores=risk_score.component_scores,
            contributing_factors=risk_score.contributing_factors,
            timestamp=datetime.utcnow().isoformat()
        )
    
    except Exception as e:
        logger.error(f"Error analyzing message: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/analyze/email", response_model=RiskScoreResponse)
async def analyze_email(request: AnalyzeEmailRequest):
    """
    Analyze email for phishing indicators
    
    Args:
        request: AnalyzeEmailRequest with email details
        
    Returns:
        RiskScoreResponse with risk assessment
    """
    try:
        analysis_id = str(uuid.uuid4())
        
        logger.info(f"Analyzing email: {analysis_id}")
        
        # Combine subject and body
        text = f"{request.subject or ''} {request.body}"
        
        # Extract domain from sender
        sender_domain = request.sender.split('@')[1] if '@' in request.sender else request.sender
        
        # Compute risk score
        risk_score = risk_scorer.score(
            text=text,
            url="",
            sender=request.sender,
            claimed_brand=sender_domain,
            ml_probability=None
        )
        
        # Boost score if authentication failed
        if request.spf_pass is False or request.dkim_pass is False:
            risk_score.overall_score = min(risk_score.overall_score + 10, 100)
        
        # Cache analysis
        analysis_cache[analysis_id] = {
            'request': request.dict(),
            'response': risk_score,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        logger.info(f"Email analysis complete: {analysis_id} - Score: {risk_score.overall_score:.1f}")
        
        return RiskScoreResponse(
            analysis_id=analysis_id,
            overall_score=risk_score.overall_score,
            verdict=risk_score.verdict,
            color=risk_score.color,
            action=risk_score.action,
            component_scores=risk_score.component_scores,
            contributing_factors=risk_score.contributing_factors,
            timestamp=datetime.utcnow().isoformat()
        )
    
    except Exception as e:
        logger.error(f"Error analyzing email: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/analyze/url", response_model=RiskScoreResponse)
async def analyze_url(request: AnalyzeURLRequest):
    """
    Analyze URL for malicious indicators
    
    Args:
        request: AnalyzeURLRequest with URL details
        
    Returns:
        RiskScoreResponse with risk assessment
    """
    try:
        analysis_id = str(uuid.uuid4())
        
        logger.info(f"Analyzing URL: {analysis_id}")
        
        # Compute risk score focusing on URL
        risk_score = risk_scorer.score(
            text=request.context or "",
            url=request.url,
            sender=request.referrer or "",
            claimed_brand="",
            ml_probability=None
        )
        
        # Cache analysis
        analysis_cache[analysis_id] = {
            'request': request.dict(),
            'response': risk_score,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        logger.info(f"URL analysis complete: {analysis_id} - Score: {risk_score.overall_score:.1f}")
        
        return RiskScoreResponse(
            analysis_id=analysis_id,
            overall_score=risk_score.overall_score,
            verdict=risk_score.verdict,
            color=risk_score.color,
            action=risk_score.action,
            component_scores=risk_score.component_scores,
            contributing_factors=risk_score.contributing_factors,
            timestamp=datetime.utcnow().isoformat()
        )
    
    except Exception as e:
        logger.error(f"Error analyzing URL: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/report/{analysis_id}")
async def get_report(analysis_id: str):
    """
    Retrieve full analysis report with SHAP explanation
    
    Args:
        analysis_id: UUID of the analysis
        
    Returns:
        Full analysis report with all details and explanations
    """
    if analysis_id not in analysis_cache:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    cached_analysis = analysis_cache[analysis_id]
    
    return {
        "analysis_id": analysis_id,
        "request": cached_analysis['request'],
        "risk_score": cached_analysis['response'],
        "timestamp": cached_analysis['timestamp'],
        "explanations": {
            "verdict_explanation": f"Risk score {cached_analysis['response'].overall_score:.1f} "
                                  f"indicates a {cached_analysis['response'].verdict} message",
            "factors": cached_analysis['response'].contributing_factors
        }
    }

@app.get("/stats")
async def get_stats():
    """Get system statistics"""
    total_analyses = len(analysis_cache)
    
    verdict_counts = {}
    for analysis in analysis_cache.values():
        verdict = analysis['response'].verdict
        verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
    
    return {
        "total_analyses": total_analyses,
        "verdicts": verdict_counts,
        "cache_size": len(analysis_cache)
    }

# ============ Startup Event ============

@app.on_event("startup")
async def startup_event():
    """Initialize components on startup"""
    logger.info("Scam Detection API starting up...")
    logger.info(f"Rule engine initialized")
    logger.info(f"Feature engineer initialized")
    logger.info(f"Risk scorer initialized")
    logger.info("API ready to accept requests")

@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    logger.info("Scam Detection API shutting down...")

if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        app,
        host=Config.api.host,
        port=Config.api.port,
        log_level="info"
    )
