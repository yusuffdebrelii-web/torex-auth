FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src
COPY Mclauncher.Core/Mclauncher.Core.csproj Mclauncher.Core/
COPY TorexAuthServer/TorexAuthServer.csproj TorexAuthServer/
RUN dotnet restore TorexAuthServer/TorexAuthServer.csproj

COPY Mclauncher.Core/ Mclauncher.Core/
COPY TorexAuthServer/ TorexAuthServer/
RUN dotnet publish TorexAuthServer/TorexAuthServer.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:11.0
WORKDIR /app
COPY --from=build /app/publish .
ENV HOST=0.0.0.0
ENV PORT=8797
ENV DB_PATH=/data/accounts.db
VOLUME ["/data"]
EXPOSE 8797
ENTRYPOINT ["dotnet", "TorexAuthServer.dll"]
