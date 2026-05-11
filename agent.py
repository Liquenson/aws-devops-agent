import boto3
import json
import anthropic
from datetime import date, datetime
from dotenv import load_dotenv
import os

load_dotenv()

client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

REGION = "eu-west-1"

ec2     = boto3.client("ec2",            region_name=REGION)
s3      = boto3.client("s3")
logs    = boto3.client("logs",           region_name=REGION)
ecs     = boto3.client("ecs",            region_name=REGION)
eks     = boto3.client("eks",            region_name=REGION)
rds     = boto3.client("rds",            region_name=REGION)
lmb     = boto3.client("lambda",         region_name=REGION)
iam     = boto3.client("iam")
ce      = boto3.client("ce",             region_name="us-east-1")
sns     = boto3.client("sns",            region_name=REGION)
sqs     = boto3.client("sqs",            region_name=REGION)
cf      = boto3.client("cloudformation", region_name=REGION)
route53 = boto3.client("route53")
cw      = boto3.client("cloudwatch",     region_name=REGION)
elb     = boto3.client("elbv2",          region_name=REGION)
ecr     = boto3.client("ecr",            region_name=REGION)
ddb     = boto3.client("dynamodb",       region_name=REGION)
cache   = boto3.client("elasticache",    region_name=REGION)
ssm     = boto3.client("ssm",            region_name=REGION)
eb      = boto3.client("events",         region_name=REGION)
apigw   = boto3.client("apigateway",     region_name=REGION)
cp      = boto3.client("codepipeline",   region_name=REGION)
cb      = boto3.client("codebuild",      region_name=REGION)
cfn     = boto3.client("cloudfront")
gd      = boto3.client("guardduty",      region_name=REGION)

# ─────────────────────────────────────────
# EC2
# ─────────────────────────────────────────
def listar_instancias_ec2():
    response = ec2.describe_instances()
    instancias = []
    for r in response["Reservations"]:
        for i in r["Instances"]:
            nombre = next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name"), "Sin nombre")
            instancias.append({"id": i["InstanceId"], "nombre": nombre, "tipo": i["InstanceType"], "estado": i["State"]["Name"], "ip_publica": i.get("PublicIpAddress", "N/A"), "az": i["Placement"]["AvailabilityZone"]})
    return instancias or [{"mensaje": "No hay instancias EC2"}]

def iniciar_instancia(instance_id):
    try:
        ec2.start_instances(InstanceIds=[instance_id])
        return {"ok": True, "mensaje": f"Instancia {instance_id} iniciandose"}
    except Exception as e:
        return {"error": str(e)}

def parar_instancia(instance_id):
    try:
        ec2.stop_instances(InstanceIds=[instance_id])
        return {"ok": True, "mensaje": f"Instancia {instance_id} deteniendose"}
    except Exception as e:
        return {"error": str(e)}

def revisar_security_groups():
    response = ec2.describe_security_groups()
    peligrosos = []
    puertos_criticos = [22, 3306, 5432, 27017, 6379, 3389]
    for sg in response["SecurityGroups"]:
        for rule in sg.get("IpPermissions", []):
            for ip in rule.get("IpRanges", []):
                if ip.get("CidrIp") == "0.0.0.0/0":
                    puerto = rule.get("FromPort", "todos")
                    peligrosos.append({"sg_id": sg["GroupId"], "nombre": sg["GroupName"], "puerto": puerto, "riesgo": "ALTO" if puerto in puertos_criticos else "MEDIO"})
    return peligrosos or [{"mensaje": "No hay security groups peligrosos"}]

def listar_vpcs():
    response = ec2.describe_vpcs()
    vpcs = []
    for v in response["Vpcs"]:
        nombre = next((t["Value"] for t in v.get("Tags", []) if t["Key"] == "Name"), "Sin nombre")
        vpcs.append({"id": v["VpcId"], "nombre": nombre, "cidr": v["CidrBlock"], "default": v["IsDefault"], "estado": v["State"]})
    return vpcs or [{"mensaje": "No hay VPCs"}]

# ─────────────────────────────────────────
# S3
# ─────────────────────────────────────────
def listar_buckets_s3():
    response = s3.list_buckets()
    buckets = []
    for b in response["Buckets"]:
        nombre = b["Name"]
        try:
            size_response = s3.list_objects_v2(Bucket=nombre)
            objetos = size_response.get("KeyCount", 0)
            size_bytes = sum(o["Size"] for o in size_response.get("Contents", []))
            size_mb = round(size_bytes / 1024 / 1024, 2)
        except:
            objetos = "Sin acceso"
            size_mb = "N/A"
        buckets.append({"nombre": nombre, "creado": b["CreationDate"].strftime("%Y-%m-%d"), "objetos": objetos, "tamano_mb": size_mb})
    return buckets or [{"mensaje": "No hay buckets S3"}]

# ─────────────────────────────────────────
# RDS
# ─────────────────────────────────────────
def listar_bases_de_datos_rds():
    try:
        response = rds.describe_db_instances()
        dbs = []
        for db in response["DBInstances"]:
            dbs.append({"id": db["DBInstanceIdentifier"], "motor": db["Engine"], "version": db["EngineVersion"], "tipo": db["DBInstanceClass"], "estado": db["DBInstanceStatus"], "almacenamiento_gb": db["AllocatedStorage"], "multi_az": db["MultiAZ"], "endpoint": db.get("Endpoint", {}).get("Address", "N/A")})
        return dbs or [{"mensaje": "No hay instancias RDS"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# EKS
# ─────────────────────────────────────────
def listar_clusters_eks():
    try:
        clusters = eks.list_clusters()["clusters"]
        resultado = []
        for nombre in clusters:
            detail = eks.describe_cluster(name=nombre)["cluster"]
            resultado.append({"nombre": detail["name"], "version": detail["version"], "estado": detail["status"], "endpoint": detail.get("endpoint", "N/A")})
        return resultado or [{"mensaje": "No hay clusters EKS"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# ECS
# ─────────────────────────────────────────
def listar_servicios_ecs():
    try:
        clusters = ecs.list_clusters()["clusterArns"]
        if not clusters:
            return [{"mensaje": "No hay clusters ECS"}]
        resultado = []
        for cluster_arn in clusters:
            cluster_name = cluster_arn.split("/")[-1]
            services = ecs.list_services(cluster=cluster_arn)["serviceArns"]
            if services:
                details = ecs.describe_services(cluster=cluster_arn, services=services)
                for s in details["services"]:
                    resultado.append({"cluster": cluster_name, "servicio": s["serviceName"], "estado": s["status"], "deseadas": s["desiredCount"], "corriendo": s["runningCount"], "pendientes": s["pendingCount"]})
        return resultado or [{"mensaje": "No hay servicios ECS"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# LAMBDA
# ─────────────────────────────────────────
def listar_funciones_lambda():
    try:
        response = lmb.list_functions()
        funciones = []
        for f in response["Functions"]:
            funciones.append({"nombre": f["FunctionName"], "runtime": f["Runtime"], "memoria_mb": f["MemorySize"], "timeout_seg": f["Timeout"], "tamano_mb": round(f["CodeSize"]/1024/1024, 2), "modificado": f["LastModified"][:10]})
        return funciones or [{"mensaje": "No hay funciones Lambda"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# IAM
# ─────────────────────────────────────────
def listar_usuarios_iam():
    try:
        response = iam.list_users()
        usuarios = []
        for u in response["Users"]:
            usuarios.append({"usuario": u["UserName"], "creado": u["CreateDate"].strftime("%Y-%m-%d"), "ultimo_acceso": str(u.get("PasswordLastUsed", "Nunca"))[:10], "arn": u["Arn"]})
        return usuarios or [{"mensaje": "No hay usuarios IAM"}]
    except Exception as e:
        return [{"error": str(e)}]

def revisar_access_keys_iam():
    try:
        usuarios = iam.list_users()["Users"]
        resultado = []
        for u in usuarios:
            keys = iam.list_access_keys(UserName=u["UserName"])["AccessKeyMetadata"]
            for k in keys:
                antiguedad = (datetime.now(k["CreateDate"].tzinfo) - k["CreateDate"]).days
                resultado.append({"usuario": u["UserName"], "key_id": k["AccessKeyId"], "estado": k["Status"], "antiguedad_dias": antiguedad, "riesgo": "ALTO" if antiguedad > 90 else "OK"})
        return resultado or [{"mensaje": "No hay access keys"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# CLOUDWATCH ALARMS
# ─────────────────────────────────────────
def listar_alarmas_cloudwatch():
    try:
        response = cw.describe_alarms()
        alarmas = []
        for a in response["MetricAlarms"]:
            alarmas.append({"nombre": a["AlarmName"], "estado": a["StateValue"], "metrica": a["MetricName"], "descripcion": a.get("AlarmDescription", "N/A")[:100]})
        alarmas.sort(key=lambda x: x["estado"] == "ALARM", reverse=True)
        return alarmas or [{"mensaje": "No hay alarmas CloudWatch"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# LOAD BALANCERS
# ─────────────────────────────────────────
def listar_load_balancers():
    try:
        response = elb.describe_load_balancers()
        lbs = []
        for lb in response["LoadBalancers"]:
            lbs.append({"nombre": lb["LoadBalancerName"], "tipo": lb["Type"], "estado": lb["State"]["Code"], "dns": lb["DNSName"], "scheme": lb["Scheme"]})
        return lbs or [{"mensaje": "No hay Load Balancers"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# ECR
# ─────────────────────────────────────────
def listar_repositorios_ecr():
    try:
        response = ecr.describe_repositories()
        repos = []
        for r in response["repositories"]:
            repos.append({"nombre": r["repositoryName"], "uri": r["repositoryUri"], "creado": r["createdAt"].strftime("%Y-%m-%d"), "mutabilidad": r["imageTagMutability"]})
        return repos or [{"mensaje": "No hay repositorios ECR"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# DYNAMODB
# ─────────────────────────────────────────
def listar_tablas_dynamodb():
    try:
        response = ddb.list_tables()
        tablas = []
        for nombre in response["TableNames"]:
            detail = ddb.describe_table(TableName=nombre)["Table"]
            tablas.append({"nombre": nombre, "estado": detail["TableStatus"], "items": detail.get("ItemCount", 0), "tamano_mb": round(detail.get("TableSizeBytes", 0)/1024/1024, 2)})
        return tablas or [{"mensaje": "No hay tablas DynamoDB"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# ELASTICACHE
# ─────────────────────────────────────────
def listar_clusters_elasticache():
    try:
        response = cache.describe_cache_clusters()
        clusters = []
        for c in response["CacheClusters"]:
            clusters.append({"id": c["CacheClusterId"], "motor": c["Engine"], "version": c["EngineVersion"], "tipo": c["CacheNodeType"], "estado": c["CacheClusterStatus"], "nodos": c["NumCacheNodes"]})
        return clusters or [{"mensaje": "No hay clusters ElastiCache"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# SNS
# ─────────────────────────────────────────
def listar_topics_sns():
    try:
        response = sns.list_topics()
        topics = []
        for t in response["Topics"]:
            arn = t["TopicArn"]
            topics.append({"nombre": arn.split(":")[-1], "arn": arn})
        return topics or [{"mensaje": "No hay topics SNS"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# SQS
# ─────────────────────────────────────────
def listar_colas_sqs():
    try:
        response = sqs.list_queues()
        colas = response.get("QueueUrls", [])
        resultado = []
        for url in colas:
            nombre = url.split("/")[-1]
            attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
            resultado.append({"nombre": nombre, "mensajes": attrs.get("ApproximateNumberOfMessages", "N/A"), "en_vuelo": attrs.get("ApproximateNumberOfMessagesNotVisible", "N/A")})
        return resultado or [{"mensaje": "No hay colas SQS"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# CLOUDFORMATION
# ─────────────────────────────────────────
def listar_stacks_cloudformation():
    try:
        response = cf.describe_stacks()
        stacks = []
        for s in response["Stacks"]:
            stacks.append({"nombre": s["StackName"], "estado": s["StackStatus"], "creado": s["CreationTime"].strftime("%Y-%m-%d")})
        return stacks or [{"mensaje": "No hay stacks CloudFormation"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# ROUTE53
# ─────────────────────────────────────────
def listar_zonas_route53():
    try:
        response = route53.list_hosted_zones()
        zonas = []
        for z in response["HostedZones"]:
            zonas.append({"nombre": z["Name"], "id": z["Id"].split("/")[-1], "privada": z["Config"]["PrivateZone"], "registros": z["ResourceRecordSetCount"]})
        return zonas or [{"mensaje": "No hay zonas Route53"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# API GATEWAY
# ─────────────────────────────────────────
def listar_apis_apigateway():
    try:
        response = apigw.get_rest_apis()
        apis = []
        for a in response["items"]:
            apis.append({"nombre": a["name"], "id": a["id"], "creado": a["createdDate"].strftime("%Y-%m-%d"), "descripcion": a.get("description", "N/A")[:80]})
        return apis or [{"mensaje": "No hay APIs en API Gateway"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# CODEPIPELINE
# ─────────────────────────────────────────
def listar_pipelines():
    try:
        response = cp.list_pipelines()
        pipelines = []
        for p in response["pipelines"]:
            try:
                state = cp.get_pipeline_state(name=p["name"])
                ultimo_estado = state["stageStates"][0]["latestExecution"]["status"] if state["stageStates"] else "N/A"
            except:
                ultimo_estado = "N/A"
            pipelines.append({"nombre": p["name"], "version": p["version"], "modificado": p["updated"].strftime("%Y-%m-%d"), "ultimo_estado": ultimo_estado})
        return pipelines or [{"mensaje": "No hay pipelines CodePipeline"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# CODEBUILD
# ─────────────────────────────────────────
def listar_proyectos_codebuild():
    try:
        nombres = cb.list_projects()["projects"]
        if not nombres:
            return [{"mensaje": "No hay proyectos CodeBuild"}]
        details = cb.batch_get_projects(names=nombres[:10])["projects"]
        resultado = []
        for p in details:
            resultado.append({"nombre": p["name"], "runtime": p["environment"]["type"], "imagen": p["environment"]["image"], "creado": p["created"].strftime("%Y-%m-%d")})
        return resultado
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# CLOUDFRONT
# ─────────────────────────────────────────
def listar_distribuciones_cloudfront():
    try:
        response = cfn.list_distributions()
        items = response.get("DistributionList", {}).get("Items", [])
        resultado = []
        for d in items:
            resultado.append({"id": d["Id"], "dominio": d["DomainName"], "estado": d["Status"], "habilitada": d["Enabled"], "origins": [o["DomainName"] for o in d["Origins"]["Items"]]})
        return resultado or [{"mensaje": "No hay distribuciones CloudFront"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# SSM
# ─────────────────────────────────────────
def listar_instancias_ssm():
    try:
        response = ssm.describe_instance_information()
        instancias = []
        for i in response["InstanceInformationList"]:
            instancias.append({"id": i["InstanceId"], "plataforma": i["PlatformName"], "version": i["PlatformVersion"], "estado_ping": i["PingStatus"], "ultimo_ping": str(i["LastPingDateTime"])[:19]})
        return instancias or [{"mensaje": "No hay instancias gestionadas por SSM"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# EVENTBRIDGE
# ─────────────────────────────────────────
def listar_reglas_eventbridge():
    try:
        response = eb.list_rules()
        reglas = []
        for r in response["Rules"]:
            reglas.append({"nombre": r["Name"], "estado": r["State"], "schedule": r.get("ScheduleExpression", r.get("EventPattern", "N/A"))[:80]})
        return reglas or [{"mensaje": "No hay reglas EventBridge"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# GUARDDUTY
# ─────────────────────────────────────────
def listar_alertas_guardduty():
    try:
        detectors = gd.list_detectors()["DetectorIds"]
        if not detectors:
            return [{"mensaje": "GuardDuty no esta habilitado"}]
        detector_id = detectors[0]
        findings = gd.list_findings(DetectorId=detector_id, FindingCriteria={"Criterion": {"severity": {"Gte": 4}}})
        if not findings["FindingIds"]:
            return [{"mensaje": "No hay alertas activas en GuardDuty"}]
        details = gd.get_findings(DetectorId=detector_id, FindingIds=findings["FindingIds"][:10])
        resultado = []
        for f in details["Findings"]:
            resultado.append({"titulo": f["Title"], "severidad": f["Severity"], "tipo": f["Type"], "region": f["Region"], "actualizado": f["UpdatedAt"][:10]})
        return resultado
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# CLOUDWATCH LOGS
# ─────────────────────────────────────────
def listar_log_groups():
    try:
        response = logs.describe_log_groups(limit=20)
        return [{"nombre": g["logGroupName"], "tamano_mb": round(g.get("storedBytes", 0)/1024/1024, 2)} for g in response.get("logGroups", [])]
    except Exception as e:
        return [{"error": str(e)}]

def ver_logs_cloudwatch(log_group, minutos=60):
    try:
        import time
        ahora = int(time.time() * 1000)
        inicio = ahora - (minutos * 60 * 1000)
        streams = logs.describe_log_streams(logGroupName=log_group, orderBy="LastEventTime", descending=True, limit=3)
        eventos = []
        for stream in streams.get("logStreams", []):
            response = logs.get_log_events(logGroupName=log_group, logStreamName=stream["logStreamName"], startTime=inicio, limit=20)
            for e in response.get("events", []):
                eventos.append({"tiempo": datetime.fromtimestamp(e["timestamp"]/1000).strftime("%H:%M:%S"), "mensaje": e["message"][:200]})
        return eventos or [{"mensaje": f"No hay logs en los ultimos {minutos} minutos"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# COSTES
# ─────────────────────────────────────────
def consultar_costes_mes():
    try:
        hoy = date.today()
        inicio = hoy.replace(day=1).strftime("%Y-%m-%d")
        fin = hoy.strftime("%Y-%m-%d")
        if inicio == fin:
            return [{"mensaje": "Aun no hay datos de costes para hoy"}]
        response = ce.get_cost_and_usage(TimePeriod={"Start": inicio, "End": fin}, Granularity="MONTHLY", Metrics=["UnblendedCost"], GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}])
        servicios = []
        for result in response["ResultsByTime"]:
            for group in result["Groups"]:
                coste = float(group["Metrics"]["UnblendedCost"]["Amount"])
                if coste > 0.01:
                    servicios.append({"servicio": group["Keys"][0], "coste_usd": round(coste, 2)})
        servicios.sort(key=lambda x: x["coste_usd"], reverse=True)
        return servicios[:10] or [{"mensaje": "Sin costes registrados este mes"}]
    except Exception as e:
        return [{"error": str(e)}]

# ─────────────────────────────────────────
# TOOLS
# ─────────────────────────────────────────
tools = [
    {"name": "listar_instancias_ec2", "description": "Lista instancias EC2 con estado, tipo, IP y zona", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "iniciar_instancia", "description": "Inicia una instancia EC2 parada", "input_schema": {"type": "object", "properties": {"instance_id": {"type": "string"}}, "required": ["instance_id"]}},
    {"name": "parar_instancia", "description": "Para una instancia EC2 en ejecucion", "input_schema": {"type": "object", "properties": {"instance_id": {"type": "string"}}, "required": ["instance_id"]}},
    {"name": "revisar_security_groups", "description": "Detecta security groups peligrosos abiertos al mundo", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_vpcs", "description": "Lista VPCs con CIDR y estado", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_buckets_s3", "description": "Lista buckets S3 con tamano y objetos", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_bases_de_datos_rds", "description": "Lista instancias RDS con motor, estado y almacenamiento", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_clusters_eks", "description": "Lista clusters EKS con version y estado", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_servicios_ecs", "description": "Lista servicios ECS en todos los clusters", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_funciones_lambda", "description": "Lista funciones Lambda con runtime y memoria", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_usuarios_iam", "description": "Lista usuarios IAM y su ultimo acceso", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "revisar_access_keys_iam", "description": "Revisa access keys IAM y detecta las mas antiguas de 90 dias", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_alarmas_cloudwatch", "description": "Lista alarmas CloudWatch especialmente las en estado ALARM", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_load_balancers", "description": "Lista Load Balancers ALB y NLB con estado y DNS", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_repositorios_ecr", "description": "Lista repositorios ECR de imagenes Docker", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_tablas_dynamodb", "description": "Lista tablas DynamoDB con estado y tamano", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_clusters_elasticache", "description": "Lista clusters ElastiCache Redis y Memcached", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_topics_sns", "description": "Lista topics SNS", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_colas_sqs", "description": "Lista colas SQS con numero de mensajes", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_stacks_cloudformation", "description": "Lista stacks CloudFormation y su estado", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_zonas_route53", "description": "Lista zonas DNS Route53", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_apis_apigateway", "description": "Lista APIs de API Gateway", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_pipelines", "description": "Lista pipelines de CodePipeline y su ultimo estado", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_proyectos_codebuild", "description": "Lista proyectos de CodeBuild", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_distribuciones_cloudfront", "description": "Lista distribuciones CloudFront CDN", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_instancias_ssm", "description": "Lista instancias gestionadas por Systems Manager", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_reglas_eventbridge", "description": "Lista reglas de EventBridge programadas", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_alertas_guardduty", "description": "Lista alertas de seguridad de GuardDuty", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "listar_log_groups", "description": "Lista grupos de logs de CloudWatch", "input_schema": {"type": "object", "properties": {}, "required": []}},
    {"name": "ver_logs_cloudwatch", "description": "Muestra logs recientes de un grupo CloudWatch", "input_schema": {"type": "object", "properties": {"log_group": {"type": "string"}, "minutos": {"type": "integer"}}, "required": ["log_group"]}},
    {"name": "consultar_costes_mes", "description": "Consulta costes AWS del mes actual por servicio", "input_schema": {"type": "object", "properties": {}, "required": []}}
]

def ejecutar_herramienta(nombre, inputs):
    mapa = {
        "listar_instancias_ec2":        lambda: listar_instancias_ec2(),
        "iniciar_instancia":            lambda: iniciar_instancia(inputs["instance_id"]),
        "parar_instancia":              lambda: parar_instancia(inputs["instance_id"]),
        "revisar_security_groups":      lambda: revisar_security_groups(),
        "listar_vpcs":                  lambda: listar_vpcs(),
        "listar_buckets_s3":            lambda: listar_buckets_s3(),
        "listar_bases_de_datos_rds":    lambda: listar_bases_de_datos_rds(),
        "listar_clusters_eks":          lambda: listar_clusters_eks(),
        "listar_servicios_ecs":         lambda: listar_servicios_ecs(),
        "listar_funciones_lambda":      lambda: listar_funciones_lambda(),
        "listar_usuarios_iam":          lambda: listar_usuarios_iam(),
        "revisar_access_keys_iam":      lambda: revisar_access_keys_iam(),
        "listar_alarmas_cloudwatch":    lambda: listar_alarmas_cloudwatch(),
        "listar_load_balancers":        lambda: listar_load_balancers(),
        "listar_repositorios_ecr":      lambda: listar_repositorios_ecr(),
        "listar_tablas_dynamodb":       lambda: listar_tablas_dynamodb(),
        "listar_clusters_elasticache":  lambda: listar_clusters_elasticache(),
        "listar_topics_sns":            lambda: listar_topics_sns(),
        "listar_colas_sqs":             lambda: listar_colas_sqs(),
        "listar_stacks_cloudformation": lambda: listar_stacks_cloudformation(),
        "listar_zonas_route53":         lambda: listar_zonas_route53(),
        "listar_apis_apigateway":       lambda: listar_apis_apigateway(),
        "listar_pipelines":             lambda: listar_pipelines(),
        "listar_proyectos_codebuild":   lambda: listar_proyectos_codebuild(),
        "listar_distribuciones_cloudfront": lambda: listar_distribuciones_cloudfront(),
        "listar_instancias_ssm":        lambda: listar_instancias_ssm(),
        "listar_reglas_eventbridge":    lambda: listar_reglas_eventbridge(),
        "listar_alertas_guardduty":     lambda: listar_alertas_guardduty(),
        "listar_log_groups":            lambda: listar_log_groups(),
        "ver_logs_cloudwatch":          lambda: ver_logs_cloudwatch(inputs["log_group"], inputs.get("minutos", 60)),
        "consultar_costes_mes":         lambda: consultar_costes_mes(),
    }
    fn = mapa.get(nombre)
    return fn() if fn else {"error": f"Herramienta {nombre} no encontrada"}

def agente(pregunta):
    messages = [{"role": "user", "content": pregunta}]
    while True:
        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=4096,
            tools=tools,
            system="Eres un agente DevOps experto en AWS con acceso completo a la infraestructura. Responde siempre en espanol de forma clara y concisa. Usa las herramientas para obtener datos reales antes de responder. Cuando detectes problemas de seguridad se especifico y da recomendaciones concretas. Cuando muestres costes ordenalos de mayor a menor.",
            messages=messages
        )
        if response.stop_reason == "tool_use":
            messages.append({"role": "assistant", "content": response.content})
            tool_results = []
            for block in response.content:
                if block.type == "tool_use":
                    print(f"   Usando: {block.name}...")
                    resultado = ejecutar_herramienta(block.name, block.input)
                    tool_results.append({"type": "tool_result", "tool_use_id": block.id, "content": json.dumps(resultado, ensure_ascii=False, default=str)})
            messages.append({"role": "user", "content": tool_results})
        elif response.stop_reason == "end_turn":
            for block in response.content:
                if hasattr(block, "text"):
                    print(f"\n{block.text}")
            break

def main():
    print("\n AWS DevOps Agent - LRA Cloud Operations")
    print("=" * 55)
    print("Servicios: EC2, S3, RDS, EKS, ECS, Lambda, IAM")
    print("           SNS, SQS, CloudFormation, Route53")
    print("           CloudWatch, ALB, ECR, DynamoDB")
    print("           ElastiCache, API Gateway, CodePipeline")
    print("           CodeBuild, CloudFront, SSM, EventBridge")
    print("           GuardDuty, Costes")
    print("\nEscribe salir para terminar\n")
    while True:
        try:
            pregunta = input("Tu: ").strip()
            if not pregunta:
                continue
            if pregunta.lower() in ["salir", "exit", "quit"]:
                print("\nHasta luego!")
                break
            print("\nAgente:")
            agente(pregunta)
            print()
        except KeyboardInterrupt:
            print("\n\nHasta luego!")
            break

if __name__ == "__main__":
    main()
