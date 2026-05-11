# AWS DevOps Agent

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![Claude AI](https://img.shields.io/badge/Claude-Sonnet%204.6-orange)
![AWS](https://img.shields.io/badge/AWS-25%2B%20servicios-FF9900?logo=amazonaws)
![boto3](https://img.shields.io/badge/boto3-SDK-yellow)

> Agente CLI inteligente para gestionar más de 25 servicios AWS en lenguaje natural, impulsado por Claude Sonnet 4.6 + boto3.

## ¿Qué hace?

En lugar de recordar comandos AWS CLI, simplemente pregunta en español:

- "¿Qué está corriendo en mi cuenta?"
- "¿Hay security groups peligrosos?"
- "¿Cuánto estoy gastando este mes?"
- "¿Qué funciones Lambda tengo?"

## Servicios soportados

EC2, S3, RDS, EKS, ECS, Lambda, IAM, SNS, SQS, CloudFormation, Route53, CloudWatch, ALB, ECR, DynamoDB, ElastiCache, API Gateway, CodePipeline, CodeBuild, CloudFront, SSM, EventBridge, GuardDuty, Costes y más.

## Requisitos

- Python 3.11+
- AWS CLI configurado (`aws configure`)
- API key de Anthropic

## Instalación

```bash
git clone https://github.com/Liquenson/aws-devops-agent.git
cd aws-devops-agent
pip install anthropic boto3 python-dotenv
```

Crea un archivo `.env`:
## Uso

```bash
python agent.py
```
Tu: ¿qué está corriendo en mi cuenta?
Tu: ¿hay security groups peligrosos?
Tu: ¿cuánto he gastado este mes?
## Autor

**Liquenson Ruben** — Ingeniero DevOps
[LinkedIn](https://www.linkedin.com/in/liquenson-ruben-490961269) · [lracloudops.com](https://lracloudops.com)
