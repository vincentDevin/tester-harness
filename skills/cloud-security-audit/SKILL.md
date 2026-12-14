---
name: cloud-security-audit
description: Professional skills and methodologies for cloud security auditing
version: 1.0.0
---

# Cloud Security Auditing

## Overview

Cloud security auditing is a critical component in assessing the security posture of cloud environments. This skill provides methods, tools, and best practices for cloud security auditing, covering major cloud platforms such as AWS, Azure, and GCP.

## Audit Scope

### 1. Identity and Access Management

**Check Items:**
- IAM policy configuration
- User permissions
- Role permissions
- Access key management

### 2. Network Security

**Check Items:**
- Security group configuration
- Network ACLs
- VPC configuration
- Traffic encryption

### 3. Data Security

**Check Items:**
- Data encryption
- Key management
- Backup strategies
- Data classification

### 4. Compliance

**Check Items:**
- Compliance frameworks
- Audit logs
- Monitoring and alerting
- Incident response

## AWS Security Auditing

### IAM Auditing

**Check IAM Policies:**
```bash
# List all IAM users
aws iam list-users

# List all IAM policies
aws iam list-policies

# Check user permissions
aws iam list-user-policies --user-name username
aws iam list-attached-user-policies --user-name username

# Check role permissions
aws iam list-role-policies --role-name rolename
```

**Common Issues:**
- Excessive permissions
- Unused access keys
- Weak password policies
- MFA not enabled

### S3 Security Auditing

**Check S3 Buckets:**
```bash
# List all buckets
aws s3 ls

# Check bucket policy
aws s3api get-bucket-policy --bucket bucketname

# Check bucket ACL
aws s3api get-bucket-acl --bucket bucketname

# Check bucket encryption
aws s3api get-bucket-encryption --bucket bucketname
```

**Common Issues:**
- Public access
- Data not encrypted
- Versioning not enabled
- Logging not enabled

### Security Group Auditing

**Check Security Groups:**
```bash
# List all security groups
aws ec2 describe-security-groups

# Check open ports
aws ec2 describe-security-groups --group-ids sg-xxx
```

**Common Issues:**
- 0.0.0.0/0 open
- Unnecessary ports open
- Overly permissive rules

### CloudTrail Auditing

**Check Audit Logs:**
```bash
# List all trails
aws cloudtrail describe-trails

# Check log file integrity
aws cloudtrail get-trail-status --name trailname
```

## Azure Security Auditing

### Subscriptions and Resource Groups

**Check Subscriptions:**
```bash
# List all subscriptions
az account list

# Check resource groups
az group list
```

### Network Security Groups

**Check NSGs:**
```bash
# List all NSGs
az network nsg list

# Check NSG rules
az network nsg rule list --nsg-name nsgname --resource-group rgname
```

### Storage Accounts

**Check Storage Accounts:**
```bash
# List all storage accounts
az storage account list

# Check access policies
az storage account show --name accountname --resource-group rgname
```

## GCP Security Auditing

### Projects and Organizations

**Check Projects:**
```bash
# List all projects
gcloud projects list

# Check IAM policies
gcloud projects get-iam-policy project-id
```

### Compute Engine

**Check Instances:**
```bash
# List all instances
gcloud compute instances list

# Check firewall rules
gcloud compute firewall-rules list
```

### Storage

**Check Buckets:**
```bash
# List all buckets
gsutil ls

# Check bucket permissions
gsutil iam get gs://bucketname
```

## Automation Tools

### Scout Suite

```bash
# AWS auditing
scout aws

# Azure auditing
scout azure

# GCP auditing
scout gcp
```

### Prowler

```bash
# AWS security auditing
prowler -c check11,check12,check13

# Full audit
prowler
```

### CloudSploit

```bash
# Scan AWS account
cloudsploit scan aws

# Scan Azure subscription
cloudsploit scan azure
```

### Pacu

```bash
# AWS penetration testing framework
pacu
```

## Audit Checklist

### IAM Security
- [ ] Check user permissions
- [ ] Check role permissions
- [ ] Check access keys
- [ ] Check password policies
- [ ] Check MFA enablement status

### Network Security
- [ ] Check security group/NSG rules
- [ ] Check VPC configuration
- [ ] Check network ACLs
- [ ] Check traffic encryption

### Data Security
- [ ] Check data encryption
- [ ] Check key management
- [ ] Check backup strategies
- [ ] Check data classification

### Compliance
- [ ] Check audit logs
- [ ] Check monitoring and alerting
- [ ] Check incident response
- [ ] Check compliance frameworks

## Common Security Issues

### 1. Excessive Permissions

**Issue:**
- IAM policies are overly permissive
- Users have administrator privileges
- Roles have excessive permissions

**Remediation:**
- Principle of least privilege
- Regular permission reviews
- Use IAM policy simulators

### 2. Public Resources

**Issue:**
- S3 buckets are publicly accessible
- Security groups allow 0.0.0.0/0
- Databases are publicly accessible

**Remediation:**
- Restrict access scope
- Use private networks
- Enable access controls

### 3. Unencrypted Data

**Issue:**
- Storage is not encrypted
- Data in transit is not encrypted
- Improper key management

**Remediation:**
- Enable encryption
- Use TLS/SSL
- Use Key Management Services (KMS)

### 4. Missing Logs

**Issue:**
- Audit logs are not enabled
- Logs are not retained
- Logs are not monitored

**Remediation:**
- Enable CloudTrail/Azure Monitor
- Set log retention policies
- Configure monitoring and alerting

## Best Practices

### 1. Least Privilege

- Grant only necessary permissions
- Regularly review permissions
- Use IAM policy simulators

### 2. Defense in Depth

- Network layer protection
- Application layer protection
- Data layer protection

### 3. Monitoring and Alerting

- Enable audit logs
- Configure monitoring and alerting
- Establish incident response procedures

### 4. Compliance

- Adhere to compliance frameworks
- Conduct regular security audits
- Document security policies

## Notes

- Perform audits only in authorized environments
- Avoid impacting production environments
- Be aware of differences between cloud platforms
- Conduct security audits regularly
